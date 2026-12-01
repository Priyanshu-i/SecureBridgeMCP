import asyncio
import fnmatch
import sys
import types
from pathlib import Path
from typing import Any

import pytest

# Ensure project root is importable
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

# Lightweight stub ONLY if `mcp` is not installed in the test runner environment
if "mcp" not in sys.modules:
    try:
        import mcp  # noqa: F401
    except ModuleNotFoundError:
        mcp_mod = types.ModuleType("mcp")
        mcp_server = types.ModuleType("mcp.server")
        mcp_ts = types.ModuleType("mcp.server.transport_security")

        class _TransportSecuritySettings:
            def __init__(self, **kwargs: Any) -> None:
                self.kwargs = kwargs

        mcp_ts.TransportSecuritySettings = _TransportSecuritySettings
        sys.modules["mcp"] = mcp_mod
        sys.modules["mcp.server"] = mcp_server
        sys.modules["mcp.server.transport_security"] = mcp_ts

from app.bridge import BridgeSession, Permissions
from app.security import DEFAULT_IGNORE_SEGMENTS, SecurityError, is_blocked_file, is_blocked_segment, resolve_sandbox_path
from app.terminal import TRUNCATION_WARNING, TerminalExecutor
from app.terminal_parser import ParseError, parse_command_line


class InMemoryFS:
    """In-memory mock of the browser File System Access API primitives."""

    def __init__(self, root_name: str = "demo-project") -> None:
        self.root_name = root_name
        self.dirs: set[str] = {""}
        self.files: dict[str, str] = {}

    def _visible(self, path: str) -> bool:
        for seg in path.split("/"):
            if seg and (is_blocked_segment(seg) or is_blocked_file(seg)):
                return False
        return True

    async def stat(self, path: str) -> dict[str, Any]:
        if path in self.dirs:
            return {"exists": True, "kind": "directory", "size": 0}
        if path in self.files:
            return {"exists": True, "kind": "file", "size": len(self.files[path].encode("utf-8"))}
        return {"exists": False, "kind": None, "size": 0}

    async def readdir(
        self,
        path: str,
        *,
        recursive: bool = False,
        include_hidden: bool = True,
        max_entries: int = 500,
        ignore_default: bool = False,
    ) -> list[dict[str, Any]]:
        prefix = f"{path}/" if path else ""
        out: list[dict[str, Any]] = []

        candidates: list[tuple[str, str, str, int]] = []
        for d in sorted(self.dirs):
            if not d or (prefix and not d.startswith(prefix)):
                continue
            rel = d[len(prefix):]
            if not recursive and "/" in rel:
                continue
            if not self._visible(d):
                continue
            name = d.rsplit("/", 1)[-1]
            if not include_hidden and name.startswith("."):
                continue
            candidates.append((d, name, "directory", 0))

        for f, content in sorted(self.files.items()):
            if prefix and not f.startswith(prefix):
                continue
            rel = f[len(prefix):]
            if not recursive and "/" in rel:
                continue
            if not self._visible(f):
                continue
            name = f.rsplit("/", 1)[-1]
            if not include_hidden and name.startswith("."):
                continue
            candidates.append((f, name, "file", len(content.encode("utf-8"))))

        candidates.sort(key=lambda item: (0 if item[2] == "directory" else 1, item[0]))
        for p, name, kind, sz in candidates[:max_entries]:
            out.append({"path": p, "name": name, "kind": kind, "size": sz})
        return out

    async def read(self, path: str) -> str:
        if path not in self.files:
            raise FileNotFoundError(path)
        return self.files[path]

    async def write(self, path: str, content: str) -> None:
        self.files[path] = content

    async def mkdir(self, path: str, *, parents: bool = True) -> None:
        parts = path.split("/")
        for i in range(1, len(parts) + 1):
            self.dirs.add("/".join(parts[:i]))

    async def copy(self, src: str, dst: str, *, recursive: bool = False) -> list[dict[str, Any]]:
        copied: list[dict[str, Any]] = []
        if src in self.files:
            self.files[dst] = self.files[src]
            copied.append({"path": dst, "lines": len(self.files[dst].splitlines())})
            return copied
        if src in self.dirs:
            if not recursive:
                raise RuntimeError("Directory copy requires -r")
            self.dirs.add(dst)
            for d in list(self.dirs):
                if d.startswith(src + "/"):
                    self.dirs.add(dst + d[len(src):])
            for f, content in list(self.files.items()):
                if f.startswith(src + "/"):
                    new_f = dst + f[len(src):]
                    self.files[new_f] = content
                    copied.append({"path": new_f, "lines": len(content.splitlines())})
        return copied

    async def move(self, src: str, dst: str) -> list[dict[str, Any]]:
        moved: list[dict[str, Any]] = []
        if src in self.files:
            content = self.files.pop(src)
            self.files[dst] = content
            moved.append({"from_path": src, "to_path": dst, "lines": len(content.splitlines())})
            return moved
        if src in self.dirs:
            self.dirs.discard(src)
            self.dirs.add(dst)
            for d in list(self.dirs):
                if d.startswith(src + "/"):
                    self.dirs.discard(d)
                    self.dirs.add(dst + d[len(src):])
            for f in list(self.files.keys()):
                if f.startswith(src + "/"):
                    content = self.files.pop(f)
                    new_f = dst + f[len(src):]
                    self.files[new_f] = content
                    moved.append({"from_path": f, "to_path": new_f, "lines": len(content.splitlines())})
        return moved

    async def remove(self, path: str, *, recursive: bool = False) -> list[dict[str, Any]]:
        deleted: list[dict[str, Any]] = []
        if path in self.files:
            content = self.files.pop(path)
            deleted.append({"path": path, "lines": len(content.splitlines())})
            return deleted
        if path in self.dirs:
            self.dirs.discard(path)
            for d in list(self.dirs):
                if d.startswith(path + "/"):
                    self.dirs.discard(d)
            for f in list(self.files.keys()):
                if f.startswith(path + "/"):
                    content = self.files.pop(f)
                    deleted.append({"path": f, "lines": len(content.splitlines())})
        return deleted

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
        import re
        rx = re.compile(pattern, re.IGNORECASE if ignore_case else 0)
        prefix = f"{path}/" if path else ""
        matches: list[dict[str, Any]] = []
        for f, content in sorted(self.files.items()):
            if prefix and not f.startswith(prefix):
                continue
            if not recursive and "/" in f[len(prefix):]:
                continue
            if not self._visible(f):
                continue
            for idx, line in enumerate(content.splitlines(), start=1):
                if rx.search(line):
                    matches.append({"path": f, "line": idx, "text": line})
                    if len(matches) >= max_results:
                        return matches
        return matches

    async def tree(self, open_folders: list[str], max_entries: int = 500) -> dict[str, Any]:
        open_set = set(open_folders) | {""}

        def build(dir_path: str) -> dict[str, Any]:
            node: dict[str, Any] = {
                "name": dir_path.rsplit("/", 1)[-1] if dir_path else self.root_name,
                "path": dir_path,
                "type": "directory",
                "isOpen": dir_path in open_set,
                "children": [],
            }
            if not node["isOpen"]:
                return node
            prefix = f"{dir_path}/" if dir_path else ""
            sub_dirs = sorted(
                d for d in self.dirs
                if d and d.startswith(prefix) and "/" not in d[len(prefix):] and self._visible(d)
            )
            sub_files = sorted(
                f for f in self.files
                if f.startswith(prefix) and "/" not in f[len(prefix):] and self._visible(f)
            )
            for d in sub_dirs:
                node["children"].append(build(d))
            for f in sub_files:
                node["children"].append({"name": f.rsplit("/", 1)[-1], "path": f, "type": "file"})
            return node

        return {"root": self.root_name, "tree": build(""), "truncated": False}


def make_session(**perm_kwargs: Any) -> BridgeSession:
    return BridgeSession(
        token="test-token",
        websocket=None,  # type: ignore[arg-type]
        folder_name="demo-project",
        permissions=Permissions(**perm_kwargs),
    )


def run_cmd(fs: InMemoryFS, session: BridgeSession, cmd: str, cwd: str | None = None):
    ex = TerminalExecutor(session, fs)
    return asyncio.run(ex.run(cmd, override_cwd=cwd))


def test_windows_scaffolding_and_aliases():
    fs = InMemoryFS()
    session = make_session()

    res = run_cmd(fs, session, r"mkdir my-project\src\components && type nul > my-project\README.md")
    assert res.exit_code == 0, res.stderr
    assert "my-project/src/components" in fs.dirs
    assert fs.files["my-project/README.md"] == ""

    res2 = run_cmd(fs, session, r'echo "console.log(1)" > my-project\src\index.js && type my-project\src\index.js')
    assert res2.exit_code == 0
    assert res2.stdout.strip() == "console.log(1)"

    res3 = run_cmd(fs, session, r"ni my-project\a.txt my-project\b.txt && dir my-project")
    assert res3.exit_code == 0
    assert "a.txt" in res3.stdout and "b.txt" in res3.stdout


def test_heredoc_quotes_and_append():
    fs = InMemoryFS()
    session = make_session()

    script = """mkdir -p src && cat << 'EOF' > src/App.js
export function App() {
  return "Hello 'World'";
}
EOF
echo "// end" >> src/App.js"""
    res = run_cmd(fs, session, script)
    assert res.exit_code == 0, res.stderr
    assert 'return "Hello \'World\'";' in fs.files["src/App.js"]
    assert fs.files["src/App.js"].endswith("// end\n")
    assert any(fc.path == "src/App.js" and fc.lines_added >= 4 for fc in res.file_changes)


def test_pipes_find_grep_head_tail_sed():
    fs = InMemoryFS()
    fs.dirs.update({"src", "src/utils", "dist"})
    fs.files["src/App.js"] = "line1\nconst App = () => {};\nline3\nline4\nline5\n"
    fs.files["src/utils/helper.js"] = "export const help = 1;\n// App helper\n"
    fs.files["dist/bundle.js"] = "compiled\n"
    session = make_session()

    res_pipe = run_cmd(fs, session, 'find . -name "*.js" | grep "App"')
    assert res_pipe.exit_code == 0
    assert "./src/App.js" in res_pipe.stdout

    res_find_ignore = run_cmd(fs, session, 'find . -type f -not -path "./dist/*"')
    assert res_find_ignore.exit_code == 0
    assert "./src/App.js" in res_find_ignore.stdout
    assert "bundle.js" not in res_find_ignore.stdout

    res_grep = run_cmd(fs, session, 'grep -rni "app" src')
    assert res_grep.exit_code == 0
    assert "src/App.js:2:" in res_grep.stdout
    assert "src/utils/helper.js:2:" in res_grep.stdout

    res_grep_l = run_cmd(fs, session, 'grep -rl "app" -i src')
    assert "src/App.js" in res_grep_l.stdout

    res_head = run_cmd(fs, session, "head -n 2 src/App.js")
    assert res_head.stdout == "line1\nconst App = () => {};\n"

    res_tail = run_cmd(fs, session, "tail -n 2 src/App.js")
    assert res_tail.stdout == "line4\nline5\n"

    res_sed_read = run_cmd(fs, session, "sed -n '2,3p' src/App.js")
    assert res_sed_read.stdout == "const App = () => {};\nline3\n"

    res_sed_edit = run_cmd(fs, session, "sed -i 's/line1/HEADER/' src/App.js")
    assert res_sed_edit.exit_code == 0
    assert fs.files["src/App.js"].startswith("HEADER\n")


def test_wildcards_cp_mv_rm():
    fs = InMemoryFS()
    fs.dirs.update({"dist", "src"})
    fs.files["dist/a.js"] = "1\n"
    fs.files["dist/b.js"] = "2\n"
    fs.files["dist/keep.css"] = "body{}\n"
    fs.files["src/main.ts"] = "console.log(1)\n"
    session = make_session(read=True, create_edit=True, move_rename=True, delete=True)

    assert run_cmd(fs, session, "ls src/*.ts").stdout.strip() == "src/main.ts"
    assert run_cmd(fs, session, "cp -r src src_copy").exit_code == 0
    assert "src_copy/main.ts" in fs.files

    assert run_cmd(fs, session, "mv src_copy/main.ts src_copy/index.ts").exit_code == 0
    assert "src_copy/index.ts" in fs.files and "src_copy/main.ts" not in fs.files

    res_rm = run_cmd(fs, session, "rm dist/*.js")
    assert res_rm.exit_code == 0
    assert "dist/a.js" not in fs.files
    assert "dist/b.js" not in fs.files
    assert "dist/keep.css" in fs.files

    res_rm_dir = run_cmd(fs, session, "rm -rf src_copy")
    assert res_rm_dir.exit_code == 0
    assert "src_copy" not in fs.dirs


def test_security_confinement_blocks_escape():
    fs = InMemoryFS()
    fs.dirs.add("sub")
    fs.files["sub/ok.txt"] = "ok"
    session = make_session(read=True, create_edit=True, move_rename=True, delete=True)

    for bad in [
        "cd ..",
        "ls ..",
        "cat ../secret.txt",
        "cat /etc/passwd",
        r"cat C:\Windows\win.ini",
        "cat .env",
        "ls .git",
        "ls node_modules",
        "rm -rf /",
    ]:
        res = run_cmd(fs, session, bad)
        assert res.exit_code != 0, f"Expected failure for {bad}"
        assert res.stderr, f"Expected stderr for {bad}"

    # Relative path inside cwd works safely
    assert run_cmd(fs, session, "cd sub && pwd && cat ok.txt").stdout == "/sub\nok"


def test_zero_trust_permission_gatekeeper():
    fs = InMemoryFS()
    fs.files["old.js"] = "x\n"
    # Default: read=True, create_edit=True, move_rename=False, delete=False
    session = make_session()

    res_rm = run_cmd(fs, session, "mkdir should_not_exist && rm old.js")
    assert res_rm.exit_code == 126
    assert "Permission Denied: 'rm'" in res_rm.stderr
    assert "should_not_exist" not in fs.dirs  # Rejected BEFORE execution!

    res_del_alias = run_cmd(fs, session, "del old.js")
    assert res_del_alias.exit_code == 126
    assert "Permission Denied: 'rm'" in res_del_alias.stderr

    res_mv = run_cmd(fs, session, "mv old.js new.js")
    assert res_mv.exit_code == 126
    assert "Permission Denied: 'mv'" in res_mv.stderr

    # Disable create_edit -> sed -i and > blocked, while sed -n still works
    session.permissions.create_edit = False
    assert run_cmd(fs, session, "sed -n '1p' old.js").exit_code == 0
    assert run_cmd(fs, session, "sed -i 's/x/y/' old.js").exit_code == 126
    assert run_cmd(fs, session, 'echo "hi" > a.txt').exit_code == 126

    # Granular per-command override
    session.permissions.create_edit = True
    session.permissions.commands["cp"] = False
    assert run_cmd(fs, session, "cp old.js copy.js").exit_code == 126
    assert run_cmd(fs, session, "touch empty.js").exit_code == 0


def test_truncation_and_demand_paging_snapshot():
    fs = InMemoryFS()
    fs.dirs.update({"closed_dir", "open_dir"})
    fs.files["closed_dir/hidden_in_closed.txt"] = "secret\n"
    fs.files["open_dir/big.txt"] = "A" * 12500
    session = make_session()

    # Big output truncated at 10,000 chars
    res_cat = run_cmd(fs, session, "cat open_dir/big.txt")
    assert res_cat.truncated is True
    assert TRUNCATION_WARNING in res_cat.stdout

    # Demand paging: ls closed_dir opens it in JSON snapshot
    res_ls = run_cmd(fs, session, "ls closed_dir")
    assert res_ls.snapshot is not None
    closed_node = next(c for c in res_ls.snapshot["tree"]["children"] if c["name"] == "closed_dir")
    assert closed_node["isOpen"] is True
    assert any(c["name"] == "hidden_in_closed.txt" for c in closed_node["children"])


def test_unterminated_heredoc_or_quote_returns_syntax_error():
    fs = InMemoryFS()
    session = make_session()
    res1 = run_cmd(fs, session, 'echo "unclosed')
    assert res1.exit_code == 2
    assert "unterminated" in res1.stderr.lower()

    res2 = run_cmd(fs, session, "cat << 'EOF'\nhello\n")
    assert res2.exit_code == 2
    assert "heredoc" in res2.stderr.lower()
