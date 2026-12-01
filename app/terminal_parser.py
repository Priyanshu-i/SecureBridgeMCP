from dataclasses import dataclass, field
from typing import Literal

SUPPORTED_COMMANDS: frozenset[str] = frozenset({
    "ls",
    "find",
    "grep",
    "cat",
    "head",
    "tail",
    "sed",
    "mkdir",
    "touch",
    "cp",
    "mv",
    "rm",
    "pwd",
    "echo",
    "cd",
})

COMMAND_ALIASES: dict[str, str] = {
    "dir": "ls",
    "type": "cat",
    "ni": "touch",
    "del": "rm",
    "erase": "rm",
    "rmdir": "rm",
    "rd": "rm",
    "move": "mv",
    "copy": "cp",
}


class ParseError(ValueError):
    """Raised when shell command syntax is invalid or malformed."""


@dataclass
class Token:
    kind: Literal["WORD", "OP", "HEREDOC"]
    value: str
    quoted: bool = False
    strip_tabs: bool = False


@dataclass
class Redirect:
    mode: Literal[">", ">>"]
    target: str


@dataclass
class CommandNode:
    raw_cmd: str
    cmd: str
    args: list[str] = field(default_factory=list)
    arg_quoted: list[bool] = field(default_factory=list)
    redirects: list[Redirect] = field(default_factory=list)
    heredoc: str | None = None
    alias_used: str | None = None
    capabilities: set[str] = field(default_factory=set)


@dataclass
class PipelineNode:
    commands: list[CommandNode]


@dataclass
class CompoundItem:
    op: Literal["&&", "||", ";"] | None
    pipeline: PipelineNode


def tokenize_shell(script: str) -> list[Token]:
    """Tokenize a shell command string with quotes, operators, Windows paths, and heredocs."""
    tokens: list[Token] = []
    pending_heredocs: list[tuple[int, str, bool]] = []
    n = len(script)
    i = 0

    def consume_heredocs(pos: int) -> int:
        nonlocal pending_heredocs
        for tok_idx, delim, strip_tabs in pending_heredocs:
            body_lines: list[str] = []
            closed = False
            while pos < n:
                nl = script.find("\n", pos)
                if nl == -1:
                    raw_line = script[pos:]
                    pos = n
                else:
                    raw_line = script[pos:nl]
                    pos = nl + 1

                line_no_cr = raw_line[:-1] if raw_line.endswith("\r") else raw_line
                check_line = line_no_cr.lstrip("\t") if strip_tabs else line_no_cr
                if check_line == delim:
                    closed = True
                    break
                body_lines.append(check_line if strip_tabs else line_no_cr)

            if not closed:
                raise ParseError(f"Syntax error: unterminated heredoc (expected '{delim}').")

            content = "\n".join(body_lines)
            if body_lines:
                content += "\n"
            tokens[tok_idx] = Token(kind="HEREDOC", value=content, quoted=True)
        pending_heredocs = []
        return pos

    while i < n:
        ch = script[i]

        if ch in (" ", "\t", "\r"):
            i += 1
            continue

        if ch == "\n":
            tokens.append(Token(kind="OP", value=";"))
            i += 1
            if pending_heredocs:
                i = consume_heredocs(i)
            continue

        # Line continuation `\` before newline
        if ch == "\\" and i + 1 < n and script[i + 1] == "\n":
            i += 2
            continue
        if ch == "\\" and i + 2 < n and script[i + 1] == "\r" and script[i + 2] == "\n":
            i += 3
            continue

        # Comment outside quotes (only at token boundary)
        if ch == "#":
            while i < n and script[i] != "\n":
                i += 1
            continue

        # Multi-char operators
        if script.startswith("&&", i):
            tokens.append(Token(kind="OP", value="&&"))
            i += 2
            continue
        if script.startswith("||", i):
            tokens.append(Token(kind="OP", value="||"))
            i += 2
            continue
        if script.startswith(">>", i):
            tokens.append(Token(kind="OP", value=">>"))
            i += 2
            continue
        if script.startswith("<<-", i) or script.startswith("<<", i):
            strip_tabs = script.startswith("<<-", i)
            i += 3 if strip_tabs else 2
            while i < n and script[i] in (" ", "\t"):
                i += 1
            if i >= n or script[i] in ("\n", ";", "&", "|", ">", "<"):
                raise ParseError("Syntax error: missing heredoc delimiter after '<<'.")
            delim, i = _read_word_token(script, i)
            if not delim:
                raise ParseError("Syntax error: empty heredoc delimiter.")
            placeholder_idx = len(tokens)
            tokens.append(Token(kind="HEREDOC", value="", quoted=True, strip_tabs=strip_tabs))
            pending_heredocs.append((placeholder_idx, delim, strip_tabs))
            continue

        # Single-char operators
        if ch in (";", "|", ">"):
            tokens.append(Token(kind="OP", value=ch))
            i += 1
            continue

        # Handle simple fd prefixes like `1>` / `1>>` or `2>&1`
        if ch in ("1", "2") and i + 1 < n and script[i + 1] == ">":
            if ch == "2" and script.startswith("2>&1", i):
                i += 4
                continue
            if ch == "1":
                i += 1
                continue

        word, quoted, i = _read_word_full(script, i)
        tokens.append(Token(kind="WORD", value=word, quoted=quoted))

    if pending_heredocs:
        raise ParseError(
            f"Syntax error: unterminated heredoc (expected '{pending_heredocs[0][1]}')."
        )

    return tokens


def _read_word_token(script: str, start: int) -> tuple[str, int]:
    val, _, next_pos = _read_word_full(script, start)
    return val, next_pos


def _read_word_full(script: str, start: int) -> tuple[str, bool, int]:
    n = len(script)
    i = start
    buf: list[str] = []
    was_quoted = False

    while i < n:
        ch = script[i]
        if ch in (" ", "\t", "\r", "\n", ";", "|", ">", "<"):
            break
        if script.startswith("&&", i) or script.startswith("||", i):
            break

        if ch == "'":
            was_quoted = True
            i += 1
            end = script.find("'", i)
            if end == -1:
                raise ParseError("Syntax error: unterminated single quote (').")
            buf.append(script[i:end])
            i = end + 1
            continue

        if ch == '"':
            was_quoted = True
            i += 1
            while i < n and script[i] != '"':
                if script[i] == "\\" and i + 1 < n:
                    nxt = script[i + 1]
                    if nxt in ('"', "\\", "$", "`"):
                        buf.append(nxt)
                        i += 2
                        continue
                buf.append(script[i])
                i += 1
            if i >= n:
                raise ParseError('Syntax error: unterminated double quote (").')
            i += 1
            continue

        if ch == "\\" and i + 1 < n:
            nxt = script[i + 1]
            # Only treat `\` as shell escape for whitespace or quotes; preserve `\` in Windows paths!
            if nxt in (" ", '"', "'"):
                buf.append(nxt)
                i += 2
                continue
            if nxt == "\n":
                i += 2
                continue

        buf.append(ch)
        i += 1

    return "".join(buf), was_quoted, i


def _normalize_command_node(node: CommandNode) -> CommandNode:
    lower_raw = node.raw_cmd.lower()

    # Special Windows idiom: `type nul > file` or `type nul >> file` -> `touch file`
    if (
        lower_raw == "type"
        and len(node.args) == 1
        and node.args[0].lower() in ("nul", "nul:")
        and len(node.redirects) == 1
    ):
        target = node.redirects[0].target
        node.alias_used = f"type {node.args[0]} {node.redirects[0].mode}"
        node.cmd = "touch"
        node.args = [target]
        node.arg_quoted = [False]
        node.redirects = []

    elif lower_raw in COMMAND_ALIASES:
        canonical = COMMAND_ALIASES[lower_raw]
        node.alias_used = node.raw_cmd
        node.cmd = canonical
        node.args, node.arg_quoted = _translate_windows_flags(lower_raw, node.args, node.arg_quoted)

    else:
        node.cmd = lower_raw

    # Compute required capabilities for Zero-Trust Gatekeeper
    caps: set[str] = set()
    if node.cmd == "sed":
        has_in_place = any(
            arg == "-i"
            or arg == "--in-place"
            or (arg.startswith("-") and not arg.startswith("--") and "i" in arg[1:])
            for arg in node.args
        )
        caps.add("sed -i" if has_in_place else "sed")
    else:
        caps.add(node.cmd)

    if node.heredoc is not None:
        caps.add("<<")
    for redir in node.redirects:
        caps.add(redir.mode)

    node.capabilities = caps
    return node


def _translate_windows_flags(
    alias: str,
    args: list[str],
    quoted: list[bool],
) -> tuple[list[str], list[bool]]:
    new_args: list[str] = []
    new_quoted: list[bool] = []

    if alias == "dir":
        for arg, q in zip(args, quoted):
            low = arg.lower()
            if not q and low == "/s":
                new_args.append("-R")
                new_quoted.append(False)
            elif not q and low == "/a":
                new_args.append("-a")
                new_quoted.append(False)
            elif not q and low in ("/b", "/w", "/p"):
                continue
            else:
                new_args.append(arg)
                new_quoted.append(q)
        return new_args, new_quoted

    if alias in ("del", "erase", "rmdir", "rd"):
        if alias in ("rmdir", "rd"):
            new_args.append("-r")
            new_quoted.append(False)
        for arg, q in zip(args, quoted):
            low = arg.lower()
            if not q and low == "/s":
                new_args.append("-r")
                new_quoted.append(False)
            elif not q and low in ("/q", "/f"):
                new_args.append("-f")
                new_quoted.append(False)
            else:
                new_args.append(arg)
                new_quoted.append(q)
        return new_args, new_quoted

    if alias == "ni":
        skip_next = False
        for arg, q in zip(args, quoted):
            if skip_next:
                skip_next = False
                continue
            low = arg.lower()
            if not q and low in ("-itemtype", "-type"):
                skip_next = True
                continue
            if not q and low in ("-path", "-force"):
                continue
            new_args.append(arg)
            new_quoted.append(q)
        return new_args, new_quoted

    if alias in ("move", "copy"):
        for arg, q in zip(args, quoted):
            if not q and arg.lower() in ("/y", "/-y"):
                continue
            new_args.append(arg)
            new_quoted.append(q)
        return new_args, new_quoted

    return args, quoted


def parse_command_line(script: str) -> list[CompoundItem]:
    """Parse a shell command string into a validated list of CompoundItems."""
    tokens = tokenize_shell(script)
    items: list[CompoundItem] = []

    i = 0
    n = len(tokens)
    next_op: Literal["&&", "||", ";"] | None = None

    while i < n:
        # Skip leading/extra `;` separators
        if tokens[i].kind == "OP" and tokens[i].value == ";":
            i += 1
            continue

        if tokens[i].kind == "OP" and tokens[i].value in ("&&", "||"):
            raise ParseError(f"Syntax error near unexpected token '{tokens[i].value}'.")

        pipeline_cmds: list[CommandNode] = []
        while i < n:
            cmd_tokens_words: list[tuple[str, bool]] = []
            redirects: list[Redirect] = []
            heredoc: str | None = None

            while i < n:
                tok = tokens[i]
                if tok.kind == "OP" and tok.value in ("&&", "||", ";", "|"):
                    break
                if tok.kind == "OP" and tok.value in (">", ">>"):
                    mode: Literal[">", ">>"] = ">" if tok.value == ">" else ">>"
                    i += 1
                    if i >= n or tokens[i].kind != "WORD":
                        raise ParseError(f"Syntax error: expected target file after '{mode}'.")
                    redirects.append(Redirect(mode=mode, target=tokens[i].value))
                    i += 1
                    continue
                if tok.kind == "HEREDOC":
                    heredoc = tok.value
                    i += 1
                    continue
                if tok.kind == "WORD":
                    cmd_tokens_words.append((tok.value, tok.quoted))
                    i += 1
                    continue
                raise ParseError(f"Unexpected token '{tok.value}'.")

            if not cmd_tokens_words:
                raise ParseError("Syntax error: empty command in pipeline.")

            raw_cmd, _ = cmd_tokens_words[0]
            args = [w for w, _ in cmd_tokens_words[1:]]
            arg_quoted = [q for _, q in cmd_tokens_words[1:]]

            node = CommandNode(
                raw_cmd=raw_cmd,
                cmd=raw_cmd.lower(),
                args=args,
                arg_quoted=arg_quoted,
                redirects=redirects,
                heredoc=heredoc,
            )
            _normalize_command_node(node)
            pipeline_cmds.append(node)

            if i < n and tokens[i].kind == "OP" and tokens[i].value == "|":
                i += 1
                if i >= n:
                    raise ParseError("Syntax error: expected command after '|'.")
                continue
            break

        items.append(CompoundItem(op=next_op, pipeline=PipelineNode(commands=pipeline_cmds)))
        next_op = None

        if i < n and tokens[i].kind == "OP" and tokens[i].value in ("&&", "||", ";"):
            op_val = tokens[i].value
            next_op = "&&" if op_val == "&&" else ("||" if op_val == "||" else ";")
            i += 1
            # Consume consecutive `;`
            if next_op == ";":
                while i < n and tokens[i].kind == "OP" and tokens[i].value == ";":
                    i += 1
            elif i >= n:
                raise ParseError(f"Syntax error: expected command after '{next_op}'.")

    return items


def collect_capabilities(items: list[CompoundItem]) -> list[tuple[str, CommandNode]]:
    """Return ordered list of (capability, CommandNode) required by the parsed AST."""
    reqs: list[tuple[str, CommandNode]] = []
    for item in items:
        pipeline = item.pipeline
        if len(pipeline.commands) > 1:
            reqs.append(("|", pipeline.commands[0]))
        for node in pipeline.commands:
            for cap in sorted(node.capabilities):
                reqs.append((cap, node))
    return reqs
