import base64
from pathlib import Path

from mcp.server.fastmcp import FastMCP
from mcp.types import Icon

from app.bridge import bridge
from app.config import TRANSPORT_SECURITY
from app.terminal import execute_terminal_command

png_path = Path(__file__).resolve().parent.parent / "static" / "logo.png"
icons: list[Icon] = []
if png_path.exists():
    b64_icon = base64.b64encode(png_path.read_bytes()).decode("utf-8")
    icons.append(
        Icon(
            src=f"data:image/png;base64,{b64_icon}",
            mimeType="image/png",
            sizes=["64x64"],
        )
    )

mcp = FastMCP(
    name="LiveFolderBridge",
    instructions=(
        "WORKSPACE TERMINAL RULES (STRICT):\n"
        "1. GATING: ONLY call `terminal` if the user explicitly provided a `session_token` in this "
        "conversation or explicitly asked to inspect/edit their LiveFolderBridge folder.\n"
        "2. SINGLE TERMINAL WORKFLOW: Use the `terminal` tool with compound commands (`&&`, `;`, `|`, "
        "`>`, `>>`, `<< 'EOF'`, quotes, `*` globs) to scaffold, search, read, and edit fast in fewer turns. "
        "Supported commands: ls (-l,-a,-R), find (-name,-maxdepth,-type,-not -path), grep (-r,-n,-i,-l), "
        "cat, head/tail (-n), sed (-n 'a,bp', -i), mkdir (-p), touch, cp (-r), mv, rm (-r,-f), pwd, echo, cd.\n"
        "3. SANDBOX & PERMISSIONS: You are strictly confined inside the shared root folder (`..` and "
        "external paths are forbidden). Always follow the `[TERMINAL PERMISSIONS]` block in the user prompt "
        "and tool outputs. Never attempt disabled commands; ask the user to toggle them if needed.\n"
        "4. DEMAND PAGING: `ls <folder>` expands that folder (`isOpen: true`) in the workspace JSON snapshot; "
        "mutations auto-refresh the snapshot.\n"
        "5. NO CODE ECHO IN CHAT: Do NOT print or repeat full written code in your chat reply unless asked. "
        "Reply briefly with files created/updated/deleted and key results."
    ),
    icons=icons or None,
    stateless_http=True,
    json_response=True,
    transport_security=TRANSPORT_SECURITY,
)


@mcp.tool()
async def terminal(
    session_token: str,
    command: str = "pwd && ls",
    cwd: str | None = None,
) -> str:
    """Execute a sandboxed terminal command inside the user's shared LiveFolderBridge directory.

    Supports compound operators (&&, ;, |, >, >>, << 'EOF' heredocs, quotes, * wildcards),
    Windows aliases (dir, type, type nul >, ni, del/erase, move, copy), and core commands
    (ls, find, grep, cat, head, tail, sed, mkdir, touch, cp, mv, rm, pwd, echo, cd).
    Returns Exit Code, CWD, Output, Error, live [TERMINAL PERMISSIONS], and refreshed JSON snapshot.
    """
    result = await execute_terminal_command(
        session_token=session_token,
        command=command,
        cwd=cwd,
        source="mcp",
    )
    return result.format_for_agent()


@mcp.prompt()
def workspace_permissions(session_token: str) -> str:
    """Return the live [TERMINAL PERMISSIONS] block and current working directory for a session."""
    session = bridge.get_session(session_token)
    cwd_display = f"/{session.cwd}" if session.cwd else "/"
    return (
        f"LiveFolderBridge Session Active (CWD: {cwd_display})\n"
        f"{session.permissions.to_prompt_block()}"
    )
