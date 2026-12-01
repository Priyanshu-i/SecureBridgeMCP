from dataclasses import dataclass, field
import difflib
import fnmatch
import re
import time
from typing import Any, Protocol

from app.bridge import BridgeSession, bridge
from app.config import MAX_FILE_BYTES, MAX_LIST_ENTRIES, TERMINAL_OUTPUT_LIMIT
from app.security import (
    DEFAULT_IGNORE_SEGMENTS,
    SecurityError,
    is_blocked_file,
    is_blocked_segment,
    resolve_sandbox_path,
)
from app.terminal_parser import (
    SUPPORTED_COMMANDS,
    CommandNode,
    CompoundItem,
    ParseError,
    collect_capabilities,
    parse_command_line,
)

TRUNCATION_WARNING = "\n...[Output truncated. Use head, tail, or grep to narrow results.]"

MUTATION_CAPABILITIES = frozenset({"mkdir", "touch", "cp", "mv", "rm", ">", ">>", "sed -i"})


class FilesystemBackend(Protocol):
    async def stat(self, path: str) -> dict[str, Any]: ...
    async def readdir(
        self,
        path: str,
        *,
        recursive: bool = False,
        include_hidden: bool = True,
        max_entries: int = MAX_LIST_ENTRIES,
        ignore_default: bool = False,
    ) -> list[dict[str, Any]]: ...
    async def read(self, path: str) -> str: ...
    async def write(self, path: str, content: str) -> None: ...
    async def mkdir(self, path: str, *, parents: bool = True) -> None: ...
    async def copy(self, src: str, dst: str, *, recursive: bool = False) -> list[dict[str, Any]]: ...
    async def move(self, src: str, dst: str) -> list[dict[str, Any]]: ...
    async def remove(self, path: str, *, recursive: bool = False) -> list[dict[str, Any]]: ...
    async def grep_dir(
        self,
        path: str,
        pattern: str,
        *,
        recursive: bool = True,
        ignore_case: bool = False,
        ignore_default: bool = True,
        max_results: int = 200,
    ) -> list[dict[str, Any]]: ...
    async def tree(self, open_folders: list[str], max_entries: int = MAX_LIST_ENTRIES) -> dict[str, Any]: ...


class BrowserFilesystemBackend:
    """Routes terminal FS primitives over WebSocket to the browser's File System Access API."""

    def __init__(self, token: str) -> None:
        self.token = token

    async def stat(self, path: str) -> dict[str, Any]:
        return await bridge.call_browser(
            self.token, "fs_stat", None, {"path": path}
        )

    async def readdir(
        self,
        path: str,
        *,
        recursive: bool = False,
        include_hidden: bool = True,
        max_entries: int = MAX_LIST_ENTRIES,
        ignore_default: bool = False,
    ) -> list[dict[str, Any]]:
        res = await bridge.call_browser(
            self.token,
            "fs_readdir",
            None,
            {
                "path": path,
                "recursive": recursive,
                "include_hidden": include_hidden,
                "max_entries": max_entries,
                "ignore_default": ignore_default,
            },
        )
        return res.get("entries", [])

    async def read(self, path: str) -> str:
        res = await bridge.call_browser(
            self.token,
            "fs_read",
            None,
            {"path": path, "max_bytes": MAX_FILE_BYTES},
        )
        return str(res.get("content", ""))

    async def write(self, path: str, content: str) -> None:
        if len(content.encode("utf-8")) > MAX_FILE_BYTES:
            raise SecurityError(f"Content exceeds maximum allowed size ({MAX_FILE_BYTES} bytes).")
        await bridge.call_browser(
            self.token,
            "fs_write",
            None,
            {"path": path, "content": content},
        )

    async def mkdir(self, path: str, *, parents: bool = True) -> None:
        await bridge.call_browser(
            self.token,
            "fs_mkdir",
            None,
            {"path": path, "parents": parents},
        )

    async def copy(self, src: str, dst: str, *, recursive: bool = False) -> list[dict[str, Any]]:
        res = await bridge.call_browser(
            self.token,
            "fs_copy",
            None,
            {"src": src, "dst": dst, "recursive": recursive},
        )
        return res.get("copied_files", [])

    async def move(self, src: str, dst: str) -> list[dict[str, Any]]:
        res = await bridge.call_browser(
            self.token,
            "fs_move",
            None,
            {"src": src, "dst": dst},
        )
        return res.get("moved_files", [])

    async def remove(self, path: str, *, recursive: bool = False) -> list[dict[str, Any]]:
        res = await bridge.call_browser(
            self.token,
            "fs_remove",
            None,
            {"path": path, "recursive": recursive},
        )
        return res.get("deleted_files", [])

    async def grep_dir(
        self,
        path: str,
        pattern: str,
        *,
        recursive: bool = True,
        ignore_case: bool = False,
        ignore_default: bool = True,
        max_results: int = 200,
    ) -> list[dict[str, Any]]:
        res = await bridge.call_browser(
            self.token,
            "fs_grep",
            None,
            {
                "path": path,
                "pattern": pattern,
                "recursive": recursive,
                "ignore_case": ignore_case,
                "ignore_default": ignore_default,
                "max_results": max_results,
            },
        )
        return res.get("matches", [])

    async def tree(self, open_folders: list[str], max_entries: int = MAX_LIST_ENTRIES) -> dict[str, Any]:
        return await bridge.call_browser(
            self.token,
            "fs_tree",
            None,
            {"open_folders": open_folders, "max_entries": max_entries},
        )


@dataclass
class FileChange:
    path: str
    action: str  # created | modified | deleted | moved | copied
    lines_added: int = 0
    lines_deleted: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "action": self.action,
            "lines_added": self.lines_added,
            "lines_deleted": self.lines_deleted,
        }


@dataclass
class TerminalResult:
    exit_code: int
    stdout: str
    stderr: str
    cwd: str
    duration_ms: int
    permissions_block: str
    snapshot: dict[str, Any] | None = None
    file_changes: list[FileChange] = field(default_factory=list)
    truncated: bool = False

    def format_for_agent(self) -> str:
        parts = [
            f"Exit Code: {self.exit_code}",
            f"CWD: /{self.cwd}" if self.cwd else "CWD: /",
            f"Output:\n{self.stdout}" if self.stdout else "Output: (empty)",
        ]
        if self.stderr:
            parts.append(f"Error:\n{self.stderr}")
        parts.append(self.permissions_block)
        if self.snapshot is not None:
            import json
            parts.append(
                "Workspace Snapshot (JSON):\n"
                + json.dumps(self.snapshot, separators=(",", ":"))
            )
        return "\n\n".join(parts)


def count_lines(text: str) -> int:
    if not text:
        return 0
    return len(text.splitlines())


def compute_line_diff(old_text: str | None, new_text: str | None) -> tuple[int, int]:
    if old_text is None and new_text is None:
        return 0, 0
    if old_text is None:
        return count_lines(new_text or ""), 0
    if new_text is None:
        return 0, count_lines(old_text)
    old_lines = old_text.splitlines()
    new_lines = new_text.splitlines()
    matcher = difflib.SequenceMatcher(None, old_lines, new_lines)
    added = 0
    deleted = 0
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "insert":
            added += j2 - j1
        elif tag == "delete":
            deleted += i2 - i1
        elif tag == "replace":
            deleted += i2 - i1
            added += j2 - j1
    return added, deleted


def _has_glob(text: str) -> bool:
    return "*" in text or "?" in text


def _format_size(size: int) -> str:
    if size < 1024:
        return f"{size}B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f}K"
    return f"{size / (1024 * 1024):.1f}M"


def _mark_open(session: BridgeSession, folder_path: str) -> None:
    session.open_folders.add("")
    if not folder_path:
        return
    parts = folder_path.split("/")
    for i in range(1, len(parts) + 1):
        session.open_folders.add("/".join(parts[:i]))


def _truncate_output(text: str) -> tuple[str, bool]:
    if len(text) <= TERMINAL_OUTPUT_LIMIT:
        return text, False
    return text[:TERMINAL_OUTPUT_LIMIT] + TRUNCATION_WARNING, True


class TerminalExecutor:
    def __init__(self, session: BridgeSession, fs: FilesystemBackend) -> None:
        self.session = session
        self.fs = fs
        self.file_changes: list[FileChange] = []
        self.mutated = False
        self.refresh_snapshot = False

    def _resolve(self, raw: str, *, allow_root: bool = False) -> str:
        return resolve_sandbox_path(raw, self.session.cwd, allow_root=allow_root)

    async def _expand_globs(self, raw_args: list[str], quoted: list[bool]) -> list[str]:
        """Expand unquoted wildcard arguments against workspace directory entries."""
        expanded: list[str] = []
        for arg, is_q in zip(raw_args, quoted):
            if is_q or not _has_glob(arg) or arg.startswith("-"):
                expanded.append(arg)
                continue

            norm = arg.strip().replace("\\", "/")
            if "/" in norm:
                parent_raw, pattern = norm.rsplit("/", 1)
                parent_rel = self._resolve(parent_raw or ".", allow_root=True)
            else:
                parent_rel = self.session.cwd
                pattern = norm

            stat = await self.fs.stat(parent_rel)
            if not stat.get("exists") or stat.get("kind") != "directory":
                expanded.append(arg)
                continue

            entries = await self.fs.readdir(
                parent_rel,
                recursive=False,
                include_hidden=pattern.startswith("."),
                max_entries=MAX_LIST_ENTRIES,
            )
            matches = [
                e["path"]
                for e in entries
                if fnmatch.fnmatch(e["name"], pattern)
            ]
            if matches:
                expanded.extend(sorted(matches))
            else:
                expanded.append(arg)
        return expanded

    async def run(self, command_str: str, override_cwd: str | None = None) -> TerminalResult:
        t0 = time.monotonic()

        if override_cwd is not None:
            clean_cwd = resolve_sandbox_path(override_cwd, "", allow_root=True)
            if clean_cwd:
                st = await self.fs.stat(clean_cwd)
                if not st.get("exists") or st.get("kind") != "directory":
                    return TerminalResult(
                        exit_code=1,
                        stdout="",
                        stderr=f"No such directory for cwd: {clean_cwd}",
                        cwd=self.session.cwd,
                        duration_ms=int((time.monotonic() - t0) * 1000),
                        permissions_block=self.session.permissions.to_prompt_block(),
                    )
            self.session.cwd = clean_cwd
            _mark_open(self.session, clean_cwd)

        if not command_str or not command_str.strip():
            snap = await self.fs.tree(sorted(self.session.open_folders))
            return TerminalResult(
                exit_code=0,
                stdout="",
                stderr="",
                cwd=self.session.cwd,
                duration_ms=int((time.monotonic() - t0) * 1000),
                permissions_block=self.session.permissions.to_prompt_block(),
                snapshot=snap,
            )

        try:
            ast = parse_command_line(command_str)
        except ParseError as exc:
            return TerminalResult(
                exit_code=2,
                stdout="",
                stderr=str(exc),
                cwd=self.session.cwd,
                duration_ms=int((time.monotonic() - t0) * 1000),
                permissions_block=self.session.permissions.to_prompt_block(),
            )

        # Zero-Trust Gatekeeper: validate all commands & capabilities BEFORE execution
        for cap, node in collect_capabilities(ast):
            if node.cmd not in SUPPORTED_COMMANDS:
                return TerminalResult(
                    exit_code=127,
                    stdout="",
                    stderr=(
                        f"Unsupported command '{node.raw_cmd}'. "
                        f"Available commands: {', '.join(sorted(SUPPORTED_COMMANDS))}."
                    ),
                    cwd=self.session.cwd,
                    duration_ms=int((time.monotonic() - t0) * 1000),
                    permissions_block=self.session.permissions.to_prompt_block(),
                )
            if not self.session.permissions.allowed_capability(cap):
                alias_note = f" (via '{node.alias_used}')" if node.alias_used else ""
                return TerminalResult(
                    exit_code=126,
                    stdout="",
                    stderr=(
                        f"Permission Denied: '{cap}'{alias_note} is disabled by the user's "
                        "terminal settings. Inform the user or proceed without this operation."
                    ),
                    cwd=self.session.cwd,
                    duration_ms=int((time.monotonic() - t0) * 1000),
                    permissions_block=self.session.permissions.to_prompt_block(),
                )

        stdout_chunks: list[str] = []
        stderr_chunks: list[str] = []
        last_code = 0

        for item in ast:
            if item.op == "&&" and last_code != 0:
                continue
            if item.op == "||" and last_code == 0:
                continue

            code, out, err = await self._run_pipeline(item.pipeline.commands)
            last_code = code
            if out:
                stdout_chunks.append(out)
            if err:
                stderr_chunks.append(err)

        raw_out = "".join(stdout_chunks)
        raw_err = "\n".join(c for c in stderr_chunks if c)
        final_out, truncated = _truncate_output(raw_out)

        snapshot: dict[str, Any] | None = None
        if self.mutated or self.refresh_snapshot:
            try:
                snapshot = await self.fs.tree(sorted(self.session.open_folders))
            except Exception:
                snapshot = None

        return TerminalResult(
            exit_code=last_code,
            stdout=final_out,
            stderr=raw_err,
            cwd=self.session.cwd,
            duration_ms=int((time.monotonic() - t0) * 1000),
            permissions_block=self.session.permissions.to_prompt_block(),
            snapshot=snapshot,
            file_changes=self.file_changes,
            truncated=truncated,
        )

    async def _run_pipeline(self, commands: list[CommandNode]) -> tuple[int, str, str]:
        pipe_input: str | None = None
        errors: list[str] = []
        last_code = 0

        for idx, cmd in enumerate(commands):
            stdin_data = cmd.heredoc if cmd.heredoc is not None else pipe_input
            try:
                code, out, err = await self._exec_single(cmd, stdin_data)
            except (SecurityError, ValueError) as exc:
                return 1, "", str(exc)

            if err:
                errors.append(err)
            last_code = code

            if cmd.redirects:
                try:
                    await self._apply_redirects(cmd, out)
                except (SecurityError, ValueError, RuntimeError) as exc:
                    errors.append(str(exc))
                    return 1, "", "\n".join(errors)
                out = ""

            pipe_input = out if idx < len(commands) - 1 else out

        return last_code, pipe_input or "", "\n".join(errors)

    async def _apply_redirects(self, cmd: CommandNode, content: str) -> None:
        self.mutated = True
        for redir in cmd.redirects:
            target = self._resolve(redir.target)
            stat = await self.fs.stat(target)
            if stat.get("exists") and stat.get("kind") == "directory":
                raise ValueError(f"Cannot redirect output to directory: {target}")

            old_text: str | None = None
            existed = bool(stat.get("exists"))
            if existed:
                old_text = await self.fs.read(target)

            if redir.mode == ">>" and old_text is not None:
                new_text = old_text + content
            else:
                new_text = content

            # Ensure parent exists? Standard shell requires parent directory to exist
            if "/" in target:
                parent = target.rsplit("/", 1)[0]
                pstat = await self.fs.stat(parent)
                if not pstat.get("exists") or pstat.get("kind") != "directory":
                    raise ValueError(f"No such file or directory: {target}")

            await self.fs.write(target, new_text)
            added, deleted = compute_line_diff(old_text, new_text)
            self.file_changes.append(
                FileChange(
                    path=target,
                    action="modified" if existed else "created",
                    lines_added=added,
                    lines_deleted=deleted,
                )
            )

    async def _exec_single(self, node: CommandNode, stdin_data: str | None) -> tuple[int, str, str]:
        cmd = node.cmd
        args = node.args
        quoted = node.arg_quoted

        if cmd == "pwd":
            out = f"/{self.session.cwd}\n" if self.session.cwd else "/\n"
            return 0, out, ""

        if cmd == "echo":
            return 0, self._cmd_echo(args), ""

        if cmd == "cd":
            return await self._cmd_cd(args)

        if cmd == "ls":
            return await self._cmd_ls(args, quoted)

        if cmd == "find":
            return await self._cmd_find(args)

        if cmd == "grep":
            return await self._cmd_grep(args, quoted, stdin_data)

        if cmd == "cat":
            return await self._cmd_cat(args, quoted, stdin_data)

        if cmd in ("head", "tail"):
            return await self._cmd_head_tail(cmd, args, quoted, stdin_data)

        if cmd == "sed":
            return await self._cmd_sed(args, quoted, stdin_data)

        if cmd == "mkdir":
            return await self._cmd_mkdir(args)

        if cmd == "touch":
            return await self._cmd_touch(args)

        if cmd == "cp":
            return await self._cmd_cp(args, quoted)

        if cmd == "mv":
            return await self._cmd_mv(args, quoted)

        if cmd == "rm":
            return await self._cmd_rm(args, quoted)

        return 127, "", f"Unsupported command: {cmd}"

    def _cmd_echo(self, args: list[str]) -> str:
        newline = True
        interpret = False
        idx = 0
        while idx < len(args) and args[idx] in ("-n", "-e", "-ne", "-en"):
            if "n" in args[idx]:
                newline = False
            if "e" in args[idx]:
                interpret = True
            idx += 1
        text = " ".join(args[idx:])
        if interpret:
            text = (
                text.replace("\\n", "\n")
                .replace("\\t", "\t")
                .replace("\\r", "\r")
                .replace("\\\\", "\\")
            )
        return text + ("\n" if newline else "")

    async def _cmd_cd(self, args: list[str]) -> tuple[int, str, str]:
        if not args or args[0] == "/":
            self.session.cwd = ""
            self.refresh_snapshot = True
            return 0, "", ""
        if len(args) > 1:
            return 1, "", "cd: too many arguments"
        target = self._resolve(args[0], allow_root=True)
        if target:
            st = await self.fs.stat(target)
            if not st.get("exists"):
                return 1, "", f"cd: No such file or directory: {target}"
            if st.get("kind") != "directory":
                return 1, "", f"cd: Not a directory: {target}"
        self.session.cwd = target
        _mark_open(self.session, target)
        self.refresh_snapshot = True
        return 0, "", ""

    async def _cmd_ls(self, args: list[str], quoted: list[bool]) -> tuple[int, str, str]:
        long_fmt = False
        show_hidden = False
        recursive = False
        raw_targets: list[str] = []
        raw_quoted: list[bool] = []

        for arg, q in zip(args, quoted):
            if not q and arg.startswith("-") and len(arg) > 1:
                for ch in arg[1:]:
                    if ch == "l":
                        long_fmt = True
                    elif ch == "a":
                        show_hidden = True
                    elif ch == "R":
                        recursive = True
                    else:
                        return 2, "", f"ls: invalid option -- '{ch}'"
            else:
                raw_targets.append(arg)
                raw_quoted.append(q)

        targets = await self._expand_globs(raw_targets, raw_quoted) if raw_targets else ["."]
        out_blocks: list[str] = []
        errors: list[str] = []
        exit_code = 0

        for raw_t in targets:
            rel = self._resolve(raw_t, allow_root=True)
            st = await self.fs.stat(rel)
            if not st.get("exists"):
                errors.append(f"No such file or directory: {rel or raw_t}")
                exit_code = 1
                continue

            if st.get("kind") == "file":
                name = rel.rsplit("/", 1)[-1]
                if long_fmt:
                    out_blocks.append(f"-rw-r--r--  {_format_size(st.get('size', 0)):>7}  {rel}")
                else:
                    out_blocks.append(name)
                continue

            # Directory -> Demand-Paging trigger!
            _mark_open(self.session, rel)
            self.refresh_snapshot = True

            entries = await self.fs.readdir(
                rel,
                recursive=recursive,
                include_hidden=show_hidden,
                max_entries=MAX_LIST_ENTRIES,
                ignore_default=True,
            )

            lines: list[str] = []
            if len(targets) > 1 or recursive:
                lines.append(f"/{rel}:" if rel else "/:")

            for entry in entries:
                epath = entry["path"]
                display = (
                    epath[len(rel) + 1:]
                    if rel and epath.startswith(rel + "/")
                    else epath
                )
                is_dir = entry["kind"] == "directory"
                suffix = "/" if is_dir else ""
                if long_fmt:
                    mode = "drwxr-xr-x" if is_dir else "-rw-r--r--"
                    sz = "-" if is_dir else _format_size(int(entry.get("size", 0)))
                    lines.append(f"{mode}  {sz:>7}  {display}{suffix}")
                else:
                    lines.append(f"{display}{suffix}")

            out_blocks.append("\n".join(lines))

        out_text = "\n\n".join(b for b in out_blocks if b)
        if out_text and not out_text.endswith("\n"):
            out_text += "\n"
        return exit_code, out_text, "\n".join(errors)

    async def _cmd_find(self, args: list[str]) -> tuple[int, str, str]:
        paths: list[str] = []
        name_pats: list[str] = []
        iname_pats: list[str] = []
        not_path_pats: list[str] = []
        type_filter: str | None = None
        maxdepth: int | None = None

        i = 0
        while i < len(args):
            tok = args[i]
            if tok in ("-name", "-iname"):
                if i + 1 >= len(args):
                    return 2, "", f"find: missing argument to '{tok}'"
                if tok == "-name":
                    name_pats.append(args[i + 1])
                else:
                    iname_pats.append(args[i + 1].lower())
                i += 2
            elif tok == "-maxdepth":
                if i + 1 >= len(args):
                    return 2, "", "find: missing argument to '-maxdepth'"
                try:
                    maxdepth = int(args[i + 1])
                except ValueError:
                    return 2, "", f"find: invalid maxdepth '{args[i + 1]}'"
                i += 2
            elif tok == "-type":
                if i + 1 >= len(args) or args[i + 1] not in ("f", "d"):
                    return 2, "", "find: -type requires 'f' or 'd'"
                type_filter = args[i + 1]
                i += 2
            elif tok in ("-not", "!") and i + 2 < len(args) and args[i + 1] == "-path":
                not_path_pats.append(args[i + 2].replace("\\", "/"))
                i += 3
            elif tok.startswith("-"):
                return 2, "", f"find: unsupported predicate '{tok}'"
            else:
                paths.append(tok)
                i += 1

        if not paths:
            paths = ["."]

        results: list[str] = []
        for raw_p in paths:
            rel = self._resolve(raw_p, allow_root=True)
            st = await self.fs.stat(rel)
            if not st.get("exists"):
                return 1, "", f"find: '{raw_p}': No such file or directory"

            if st.get("kind") == "file":
                entries = [{"path": rel, "name": rel.rsplit("/", 1)[-1], "kind": "file"}]
            else:
                entries = await self.fs.readdir(
                    rel,
                    recursive=True,
                    include_hidden=True,
                    max_entries=MAX_LIST_ENTRIES,
                    ignore_default=True,
                )

            base_depth = len([p for p in rel.split("/") if p]) if rel else 0
            for entry in entries:
                epath = entry["path"]
                ename = entry["name"]
                ekind = entry["kind"]

                if maxdepth is not None:
                    edepth = len([p for p in epath.split("/") if p]) - base_depth
                    if edepth > maxdepth:
                        continue

                if type_filter == "f" and ekind != "file":
                    continue
                if type_filter == "d" and ekind != "directory":
                    continue

                if name_pats and not any(fnmatch.fnmatch(ename, pat) for pat in name_pats):
                    continue
                if iname_pats and not any(fnmatch.fnmatch(ename.lower(), pat) for pat in iname_pats):
                    continue

                check_path = f"./{epath}"
                if not_path_pats and any(
                    fnmatch.fnmatch(epath, p.lstrip("./")) or fnmatch.fnmatch(check_path, p)
                    for p in not_path_pats
                ):
                    continue

                if raw_p in (".", "./") and self.session.cwd == "":
                    results.append(f"./{epath}")
                else:
                    results.append(epath)

        out = "\n".join(results) + ("\n" if results else "")
        return 0, out, ""

    async def _cmd_grep(
        self,
        args: list[str],
        quoted: list[bool],
        stdin_data: str | None,
    ) -> tuple[int, str, str]:
        recursive = False
        line_numbers = False
        ignore_case = False
        files_only = False
        fixed = False
        invert = False
        pattern: str | None = None
        raw_files: list[str] = []
        raw_quoted: list[bool] = []

        i = 0
        while i < len(args):
            arg = args[i]
            q = quoted[i]
            if not q and arg == "-e":
                if i + 1 >= len(args):
                    return 2, "", "grep: option requires an argument -- 'e'"
                pattern = args[i + 1]
                i += 2
                continue
            if not q and arg.startswith("-") and len(arg) > 1 and pattern is None and not raw_files:
                for ch in arg[1:]:
                    if ch in ("r", "R"):
                        recursive = True
                    elif ch == "n":
                        line_numbers = True
                    elif ch == "i":
                        ignore_case = True
                    elif ch == "l":
                        files_only = True
                    elif ch == "F":
                        fixed = True
                    elif ch == "v":
                        invert = True
                    elif ch == "E":
                        fixed = False
                    else:
                        return 2, "", f"grep: invalid option -- '{ch}'"
                i += 1
                continue

            if pattern is None:
                pattern = arg
            else:
                raw_files.append(arg)
                raw_quoted.append(q)
            i += 1

        if pattern is None:
            return 2, "", "grep: missing search pattern"

        flags = re.IGNORECASE if ignore_case else 0
        try:
            rx = re.compile(re.escape(pattern) if fixed else pattern, flags)
        except re.error:
            rx = re.compile(re.escape(pattern), flags)

        # Stdin mode (in a pipe)
        if not raw_files and stdin_data is not None and not recursive:
            matched_lines: list[str] = []
            for idx, line in enumerate(stdin_data.splitlines(), start=1):
                hit = bool(rx.search(line))
                if invert:
                    hit = not hit
                if hit:
                    if files_only:
                        return 0, "(standard input)\n", ""
                    matched_lines.append(f"{idx}:{line}" if line_numbers else line)
            return (0 if matched_lines else 1), (
                "\n".join(matched_lines) + ("\n" if matched_lines else "")
            ), ""

        if not raw_files:
            if recursive:
                raw_files = ["."]
                raw_quoted = [False]
            else:
                return 2, "", "grep: missing file operand"

        targets = await self._expand_globs(raw_files, raw_quoted)
        out_lines: list[str] = []
        matched_files: set[str] = set()
        errors: list[str] = []
        multi = len(targets) > 1 or recursive

        for raw_t in targets:
            rel = self._resolve(raw_t, allow_root=True)
            st = await self.fs.stat(rel)
            if not st.get("exists"):
                errors.append(f"grep: {rel or raw_t}: No such file or directory")
                continue

            if st.get("kind") == "directory":
                if not recursive:
                    errors.append(f"grep: {rel or '.'}: Is a directory")
                    continue
                if not invert and not fixed:
                    # Fast single-RPC directory grep in browser
                    matches = await self.fs.grep_dir(
                        rel,
                        pattern,
                        recursive=True,
                        ignore_case=ignore_case,
                        ignore_default=True,
                        max_results=300,
                    )
                    for m in matches:
                        mpath = m["path"]
                        if files_only:
                            if mpath not in matched_files:
                                matched_files.add(mpath)
                                out_lines.append(mpath)
                        elif line_numbers:
                            out_lines.append(f"{mpath}:{m['line']}:{m['text']}")
                        else:
                            out_lines.append(f"{mpath}:{m['text']}")
                    continue

                entries = await self.fs.readdir(
                    rel,
                    recursive=True,
                    include_hidden=False,
                    max_entries=MAX_LIST_ENTRIES,
                    ignore_default=True,
                )
                file_paths = [e["path"] for e in entries if e["kind"] == "file"]
            else:
                file_paths = [rel]

            for fpath in file_paths:
                try:
                    content = await self.fs.read(fpath)
                except Exception as exc:
                    errors.append(f"grep: {fpath}: {exc}")
                    continue
                if "\x00" in content:
                    continue
                for lno, line in enumerate(content.splitlines(), start=1):
                    hit = bool(rx.search(line))
                    if invert:
                        hit = not hit
                    if hit:
                        if files_only:
                            if fpath not in matched_files:
                                matched_files.add(fpath)
                                out_lines.append(fpath)
                            break
                        prefix = f"{fpath}:" if multi else ""
                        num = f"{lno}:" if line_numbers else ""
                        out_lines.append(f"{prefix}{num}{line}")

        if errors and not out_lines:
            return 2, "", "\n".join(errors)
        return (0 if out_lines else 1), (
            "\n".join(out_lines) + ("\n" if out_lines else "")
        ), "\n".join(errors)

    async def _cmd_cat(
        self,
        args: list[str],
        quoted: list[bool],
        stdin_data: str | None,
    ) -> tuple[int, str, str]:
        if not args:
            return 0, stdin_data or "", ""

        targets = await self._expand_globs(args, quoted)
        chunks: list[str] = []
        errors: list[str] = []
        code = 0

        for raw_t in targets:
            rel = self._resolve(raw_t)
            st = await self.fs.stat(rel)
            if not st.get("exists"):
                errors.append(f"No such file or directory: {rel}")
                code = 1
                continue
            if st.get("kind") == "directory":
                errors.append(f"cat: {rel}: Is a directory")
                code = 1
                continue
            text = await self.fs.read(rel)
            chunks.append(text)

        return code, "".join(chunks), "\n".join(errors)

    async def _cmd_head_tail(
        self,
        cmd: str,
        args: list[str],
        quoted: list[bool],
        stdin_data: str | None,
    ) -> tuple[int, str, str]:
        num_lines = 10
        raw_files: list[str] = []
        raw_quoted: list[bool] = []

        i = 0
        while i < len(args):
            arg = args[i]
            q = quoted[i]
            if not q and arg == "-n":
                if i + 1 >= len(args):
                    return 2, "", f"{cmd}: option requires an argument -- 'n'"
                try:
                    num_lines = max(0, int(args[i + 1]))
                except ValueError:
                    return 2, "", f"{cmd}: invalid number of lines: '{args[i + 1]}'"
                i += 2
            elif not q and arg.startswith("-n") and arg[2:].isdigit():
                num_lines = int(arg[2:])
                i += 1
            elif not q and arg.startswith("-") and arg[1:].isdigit():
                num_lines = int(arg[1:])
                i += 1
            else:
                raw_files.append(arg)
                raw_quoted.append(q)
                i += 1

        def slice_lines(text: str) -> str:
            lines = text.splitlines(keepends=True)
            selected = lines[:num_lines] if cmd == "head" else (lines[-num_lines:] if num_lines > 0 else [])
            out = "".join(selected)
            if out and not out.endswith("\n"):
                out += "\n"
            return out

        if not raw_files:
            return 0, slice_lines(stdin_data or ""), ""

        targets = await self._expand_globs(raw_files, raw_quoted)
        outputs: list[str] = []
        errors: list[str] = []
        code = 0

        for raw_t in targets:
            rel = self._resolve(raw_t)
            st = await self.fs.stat(rel)
            if not st.get("exists"):
                errors.append(f"No such file or directory: {rel}")
                code = 1
                continue
            if st.get("kind") == "directory":
                errors.append(f"{cmd}: error reading '{rel}': Is a directory")
                code = 1
                continue
            content = await self.fs.read(rel)
            if len(targets) > 1:
                outputs.append(f"==> {rel} <==\n{slice_lines(content)}")
            else:
                outputs.append(slice_lines(content))

        return code, "\n".join(outputs), "\n".join(errors)

    async def _cmd_sed(
        self,
        args: list[str],
        quoted: list[bool],
        stdin_data: str | None,
    ) -> tuple[int, str, str]:
        suppress_default = False
        in_place = False
        scripts: list[str] = []
        raw_files: list[str] = []
        raw_quoted: list[bool] = []

        i = 0
        while i < len(args):
            arg = args[i]
            q = quoted[i]
            if not q and arg in ("-n", "--quiet", "--silent"):
                suppress_default = True
                i += 1
            elif not q and arg in ("-i", "--in-place"):
                in_place = True
                # Skip optional macOS empty backup suffix: `sed -i '' '...' file`
                if i + 1 < len(args) and args[i + 1] == "":
                    i += 2
                else:
                    i += 1
            elif not q and arg in ("-ni", "-in"):
                suppress_default = True
                in_place = True
                i += 1
            elif not q and arg == "-e":
                if i + 1 >= len(args):
                    return 2, "", "sed: option requires an argument -- 'e'"
                scripts.append(args[i + 1])
                i += 2
            elif not q and arg == "-E":
                i += 1
            elif not scripts:
                scripts.append(arg)
                i += 1
            else:
                raw_files.append(arg)
                raw_quoted.append(q)
                i += 1

        if not scripts:
            return 2, "", "sed: missing script expression"

        if in_place and not raw_files:
            return 2, "", "sed: -i requires at least one file argument"

        def apply_sed_scripts(text: str) -> str:
            lines = text.splitlines(keepends=True)
            for expr in scripts:
                lines = _eval_sed_expr(expr, lines, suppress_default)
            return "".join(lines)

        if not raw_files:
            try:
                return 0, apply_sed_scripts(stdin_data or ""), ""
            except ValueError as exc:
                return 2, "", f"sed: {exc}"

        targets = await self._expand_globs(raw_files, raw_quoted)
        outputs: list[str] = []
        errors: list[str] = []
        code = 0

        for raw_t in targets:
            rel = self._resolve(raw_t)
            st = await self.fs.stat(rel)
            if not st.get("exists"):
                errors.append(f"No such file or directory: {rel}")
                code = 1
                continue
            if st.get("kind") == "directory":
                errors.append(f"sed: {rel}: Is a directory")
                code = 1
                continue

            old_text = await self.fs.read(rel)
            try:
                new_text = apply_sed_scripts(old_text)
            except ValueError as exc:
                return 2, "", f"sed: {exc}"

            if in_place:
                self.mutated = True
                await self.fs.write(rel, new_text)
                added, deleted = compute_line_diff(old_text, new_text)
                self.file_changes.append(
                    FileChange(
                        path=rel,
                        action="modified",
                        lines_added=added,
                        lines_deleted=deleted,
                    )
                )
            else:
                outputs.append(new_text)

        return code, "".join(outputs), "\n".join(errors)

    async def _cmd_mkdir(self, args: list[str]) -> tuple[int, str, str]:
        parents = False
        targets: list[str] = []
        for arg in args:
            if arg == "-p":
                parents = True
            elif arg.startswith("-"):
                return 2, "", f"mkdir: invalid option '{arg}'"
            else:
                targets.append(arg)

        if not targets:
            return 2, "", "mkdir: missing operand"

        self.mutated = True
        errors: list[str] = []
        code = 0
        for raw_t in targets:
            rel = self._resolve(raw_t)
            st = await self.fs.stat(rel)
            if st.get("exists"):
                if st.get("kind") == "file":
                    errors.append(f"mkdir: cannot create directory '{rel}': File exists")
                    code = 1
                    continue
                if not parents:
                    errors.append(f"mkdir: cannot create directory '{rel}': File exists")
                    code = 1
                    continue
                continue

            # Support Windows-style nested creation (`mkdir a\b\c`) seamlessly as well as `-p`
            await self.fs.mkdir(rel, parents=True)
            _mark_open(self.session, rel.rsplit("/", 1)[0] if "/" in rel else "")
        return code, "", "\n".join(errors)

    async def _cmd_touch(self, args: list[str]) -> tuple[int, str, str]:
        targets = [a for a in args if not a.startswith("-")]
        if not targets:
            return 2, "", "touch: missing file operand"

        self.mutated = True
        errors: list[str] = []
        code = 0
        for raw_t in targets:
            rel = self._resolve(raw_t)
            st = await self.fs.stat(rel)
            if st.get("exists"):
                continue
            if "/" in rel:
                parent = rel.rsplit("/", 1)[0]
                pst = await self.fs.stat(parent)
                if not pst.get("exists") or pst.get("kind") != "directory":
                    errors.append(f"touch: cannot touch '{rel}': No such file or directory")
                    code = 1
                    continue
            await self.fs.write(rel, "")
            self.file_changes.append(
                FileChange(path=rel, action="created", lines_added=0, lines_deleted=0)
            )
        return code, "", "\n".join(errors)

    async def _cmd_cp(self, args: list[str], quoted: list[bool]) -> tuple[int, str, str]:
        recursive = False
        raw_paths: list[str] = []
        raw_quoted: list[bool] = []
        for arg, q in zip(args, quoted):
            if not q and arg in ("-r", "-R", "-a"):
                recursive = True
            elif not q and arg.startswith("-"):
                return 2, "", f"cp: invalid option '{arg}'"
            else:
                raw_paths.append(arg)
                raw_quoted.append(q)

        if len(raw_paths) < 2:
            return 2, "", "cp: missing destination file operand"

        srcs = await self._expand_globs(raw_paths[:-1], raw_quoted[:-1])
        dst_raw = raw_paths[-1]
        dst_rel = self._resolve(dst_raw, allow_root=True)
        dst_stat = await self.fs.stat(dst_rel)
        dst_is_dir = dst_stat.get("exists") and dst_stat.get("kind") == "directory"

        if len(srcs) > 1 and not dst_is_dir:
            return 1, "", f"cp: target '{dst_raw}' is not a directory"

        self.mutated = True
        for raw_s in srcs:
            src_rel = self._resolve(raw_s)
            src_stat = await self.fs.stat(src_rel)
            if not src_stat.get("exists"):
                return 1, "", f"cp: cannot stat '{src_rel}': No such file or directory"
            if src_stat.get("kind") == "directory" and not recursive:
                return 1, "", f"cp: -r not specified; omitting directory '{src_rel}'"

            final_dst = (
                f"{dst_rel}/{src_rel.rsplit('/', 1)[-1]}".lstrip("/")
                if dst_is_dir
                else dst_rel
            )
            copied = await self.fs.copy(src_rel, final_dst, recursive=recursive)
            for item in copied:
                self.file_changes.append(
                    FileChange(
                        path=item["path"],
                        action="copied",
                        lines_added=int(item.get("lines", 0)),
                        lines_deleted=0,
                    )
                )
        return 0, "", ""

    async def _cmd_mv(self, args: list[str], quoted: list[bool]) -> tuple[int, str, str]:
        raw_paths: list[str] = []
        raw_quoted: list[bool] = []
        for arg, q in zip(args, quoted):
            if not q and arg in ("-f", "-n"):
                continue
            elif not q and arg.startswith("-"):
                return 2, "", f"mv: invalid option '{arg}'"
            else:
                raw_paths.append(arg)
                raw_quoted.append(q)

        if len(raw_paths) < 2:
            return 2, "", "mv: missing destination file operand"

        srcs = await self._expand_globs(raw_paths[:-1], raw_quoted[:-1])
        dst_raw = raw_paths[-1]
        dst_rel = self._resolve(dst_raw, allow_root=True)
        dst_stat = await self.fs.stat(dst_rel)
        dst_is_dir = dst_stat.get("exists") and dst_stat.get("kind") == "directory"

        if len(srcs) > 1 and not dst_is_dir:
            return 1, "", f"mv: target '{dst_raw}' is not a directory"

        self.mutated = True
        for raw_s in srcs:
            src_rel = self._resolve(raw_s)
            src_stat = await self.fs.stat(src_rel)
            if not src_stat.get("exists"):
                return 1, "", f"mv: cannot stat '{src_rel}': No such file or directory"

            final_dst = (
                f"{dst_rel}/{src_rel.rsplit('/', 1)[-1]}".lstrip("/")
                if dst_is_dir
                else dst_rel
            )
            moved = await self.fs.move(src_rel, final_dst)
            for item in moved:
                self.file_changes.append(
                    FileChange(
                        path=item.get("to_path", final_dst),
                        action="moved",
                        lines_added=int(item.get("lines", 0)),
                        lines_deleted=0,
                    )
                )
        return 0, "", ""

    async def _cmd_rm(self, args: list[str], quoted: list[bool]) -> tuple[int, str, str]:
        recursive = False
        force = False
        raw_targets: list[str] = []
        raw_quoted: list[bool] = []

        for arg, q in zip(args, quoted):
            if not q and arg.startswith("-") and len(arg) > 1:
                for ch in arg[1:]:
                    if ch in ("r", "R"):
                        recursive = True
                    elif ch == "f":
                        force = True
                    else:
                        return 2, "", f"rm: invalid option -- '{ch}'"
            else:
                raw_targets.append(arg)
                raw_quoted.append(q)

        if not raw_targets:
            if force:
                return 0, "", ""
            return 2, "", "rm: missing operand"

        targets = await self._expand_globs(raw_targets, raw_quoted)
        self.mutated = True
        errors: list[str] = []
        code = 0

        for raw_t in targets:
            rel = self._resolve(raw_t, allow_root=True)
            if not rel:
                errors.append("rm: refusing to remove workspace root '/'")
                code = 1
                continue
            st = await self.fs.stat(rel)
            if not st.get("exists"):
                if not force:
                    errors.append(f"rm: cannot remove '{rel}': No such file or directory")
                    code = 1
                continue
            if st.get("kind") == "directory" and not recursive:
                errors.append(f"rm: cannot remove '{rel}': Is a directory (use -r)")
                code = 1
                continue

            deleted_items = await self.fs.remove(rel, recursive=recursive)
            for item in deleted_items:
                self.file_changes.append(
                    FileChange(
                        path=item["path"],
                        action="deleted",
                        lines_added=0,
                        lines_deleted=int(item.get("lines", 0)),
                    )
                )
        return code, "", "\n".join(errors)


def _eval_sed_expr(expr: str, lines: list[str], suppress_default: bool) -> list[str]:
    s = expr.strip()
    if not s:
        raise ValueError("empty expression")

    # Line print: '50,120p' | '10p' | '50,$p'
    m_print = re.fullmatch(r"(\d+|\$)(?:,(\d+|\$))?p", s)
    if m_print:
        total = len(lines)
        start = total if m_print.group(1) == "$" else int(m_print.group(1))
        end = start if m_print.group(2) is None else (total if m_print.group(2) == "$" else int(m_print.group(2)))
        start_idx = max(0, start - 1)
        end_idx = min(total, end)
        if start_idx >= end_idx or start < 1:
            return []
        return lines[start_idx:end_idx]

    # Line delete: '10d' | '5,10d'
    m_del = re.fullmatch(r"(\d+|\$)(?:,(\d+|\$))?d", s)
    if m_del:
        total = len(lines)
        start = total if m_del.group(1) == "$" else int(m_del.group(1))
        end = start if m_del.group(2) is None else (total if m_del.group(2) == "$" else int(m_del.group(2)))
        out = [ln for idx, ln in enumerate(lines, start=1) if not (start <= idx <= end)]
        return [] if suppress_default else out

    # Substitution: [addr]s<delim>pattern<delim>repl<delim>[flags]
    m_addr = re.match(r"^(?:(\d+|\$)(?:,(\d+|\$))?)?s(.)", s)
    if not m_addr:
        raise ValueError(f"unsupported sed expression: '{expr}'")

    total = len(lines)
    if m_addr.group(1):
        start_line = total if m_addr.group(1) == "$" else int(m_addr.group(1))
        end_line = (
            start_line
            if m_addr.group(2) is None
            else (total if m_addr.group(2) == "$" else int(m_addr.group(2)))
        )
    else:
        start_line, end_line = 1, max(1, total)

    delim = m_addr.group(3)
    rest = s[m_addr.end():]
    parts, ok = _split_sed_delim(rest, delim)
    if not ok or len(parts) < 2:
        raise ValueError(f"malformed substitution expression: '{expr}'")

    pat_str = parts[0]
    repl_str = parts[1].replace("\\n", "\n").replace("\\t", "\t")
    flags_str = parts[2] if len(parts) > 2 else ""

    re_flags = re.IGNORECASE if "i" in flags_str or "I" in flags_str else 0
    count = 0 if "g" in flags_str else 1
    print_matched = "p" in flags_str

    try:
        rx = re.compile(pat_str, re_flags)
    except re.error as exc:
        raise ValueError(f"invalid regex '{pat_str}': {exc}") from exc

    # Convert sed `&` and `\1` backrefs for Python re.sub
    py_repl = _sed_repl_to_python(repl_str)

    result_lines: list[str] = []
    for idx, line in enumerate(lines, start=1):
        ending = "\n" if line.endswith("\n") else ""
        body = line[:-1] if ending else line
        if start_line <= idx <= end_line:
            new_body, n_subs = rx.subn(py_repl, body, count=count)
            new_line = new_body + ending
            if suppress_default:
                if print_matched and n_subs > 0:
                    result_lines.append(new_line)
            else:
                result_lines.append(new_line)
                if print_matched and n_subs > 0:
                    result_lines.append(new_line)
        else:
            if not suppress_default:
                result_lines.append(line)
    return result_lines


def _split_sed_delim(text: str, delim: str) -> tuple[list[str], bool]:
    parts: list[str] = []
    buf: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            if text[i + 1] == delim:
                buf.append(delim)
                i += 2
                continue
            buf.append(ch)
            buf.append(text[i + 1])
            i += 2
            continue
        if ch == delim:
            parts.append("".join(buf))
            buf = []
            i += 1
            if len(parts) == 2:
                parts.append(text[i:])
                return parts, True
            continue
        buf.append(ch)
        i += 1
    if len(parts) == 1:
        parts.append("".join(buf))
        return parts, True
    return parts, False


def _sed_repl_to_python(repl: str) -> str:
    out: list[str] = []
    i = 0
    n = len(repl)
    while i < n:
        ch = repl[i]
        if ch == "\\" and i + 1 < n:
            nxt = repl[i + 1]
            if nxt == "&":
                out.append("&")
            elif nxt.isdigit():
                out.append(f"\\g<{nxt}>")
            else:
                out.append("\\" + nxt)
            i += 2
            continue
        if ch == "&":
            out.append("\\g<0>")
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


async def execute_terminal_command(
    session_token: str,
    command: str,
    cwd: str | None = None,
    *,
    source: str = "mcp",
) -> TerminalResult:
    """Validate, execute, and emit live UI activity for a sandboxed terminal command."""
    session = bridge.get_session(session_token)
    backend = BrowserFilesystemBackend(session.token)
    executor = TerminalExecutor(session, backend)

    exec_id = f"exec_{int(time.time() * 1000)}_{len(session.pending)}"
    await bridge.emit_event(
        session.token,
        "terminal_started",
        {
            "exec_id": exec_id,
            "command": command,
            "cwd": cwd if cwd is not None else session.cwd,
            "source": source,
        },
    )

    result = await executor.run(command, override_cwd=cwd)

    await bridge.emit_event(
        session.token,
        "terminal_activity",
        {
            "exec_id": exec_id,
            "command": command,
            "cwd": result.cwd,
            "exit_code": result.exit_code,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "duration_ms": result.duration_ms,
            "truncated": result.truncated,
            "file_changes": [fc.to_dict() for fc in result.file_changes],
            "snapshot": result.snapshot,
            "permissions": session.permissions.to_dict(),
            "source": source,
        },
    )

    return result
