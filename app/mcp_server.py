import base64
from pathlib import Path

from mcp.server.fastmcp import FastMCP
from mcp.types import Icon

from app.bridge import bridge
from app.config import MAX_FILE_BYTES, MAX_LIST_ENTRIES, TRANSPORT_SECURITY
from app.security import SecurityError, sanitize_rel_path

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
        "WORKSPACE AGENT RULES (STRICT):\n"
        "1. GATING: ONLY call LiveFolderBridge tools if the user explicitly provided a "
        "`session_token` in this conversation or explicitly asked to inspect/edit their "
        "LiveFolderBridge folder. NEVER call these tools for general coding questions or standalone snippets.\n"
        "2. AUTONOMOUS EXECUTION: Once a `session_token` is given, act like an IDE coding agent. "
        "Use `list_files` and `search_files` first, read only needed files (or line ranges for large files), "
        "prefer `patch_file` over rewriting whole files, and directly create/edit/delete files to complete the task.\n"
        "3. NO CODE ECHO IN CHAT: After calling `create_file`, `write_file`, or `patch_file`, "
        "DO NOT print, quote, or repeat the written code in your chat reply unless the user explicitly asks to see it. "
        "Reply ONLY with a brief bullet list of files created/updated/deleted and what changed."
    ),
    icons=icons or None,
    stateless_http=True,
    json_response=True,
    transport_security=TRANSPORT_SECURITY,
)


@mcp.tool()
async def list_files(
    session_token: str,
    path: str = "",
    recursive: bool = True,
) -> dict:
    """List files/folders in the shared workspace. ONLY use when user provided a session_token."""
    clean_path = sanitize_rel_path(path, allow_root=True)
    return await bridge.call_browser(
        token=session_token,
        action="list_files",
        required_perm="read",
        payload={"path": clean_path, "recursive": recursive, "max_entries": MAX_LIST_ENTRIES},
    )


@mcp.tool()
async def search_files(
    session_token: str,
    query: str,
    path: str = "",
    max_results: int = 50,
) -> dict:
    """Search text across workspace files and return matching file paths and line numbers. ONLY use when user provided a session_token."""
    if not query or not query.strip():
        raise ValueError("Search query cannot be empty.")
    clean_path = sanitize_rel_path(path, allow_root=True)
    capped = max(1, min(max_results, 100))
    return await bridge.call_browser(
        token=session_token,
        action="search_files",
        required_perm="read",
        payload={"path": clean_path, "query": query, "max_results": capped},
    )


@mcp.tool()
async def read_file(
    session_token: str,
    path: str,
    start_line: int | None = None,
    end_line: int | None = None,
) -> dict:
    """Read a workspace file (optionally a 1-indexed inclusive line range for large files). ONLY use when user provided a session_token."""
    clean_path = sanitize_rel_path(path)
    return await bridge.call_browser(
        token=session_token,
        action="read_file",
        required_perm="read",
        payload={
            "path": clean_path,
            "max_bytes": MAX_FILE_BYTES,
            "start_line": start_line,
            "end_line": end_line,
        },
    )


@mcp.tool()
async def patch_file(
    session_token: str,
    path: str,
    old_text: str,
    new_text: str,
) -> str:
    """Apply a targeted search-and-replace edit to an EXISTING file (preferred over write_file). Requires Write permission."""
    clean_path = sanitize_rel_path(path)
    if not old_text:
        raise ValueError("old_text must be non-empty.")
    if len(new_text.encode("utf-8")) > MAX_FILE_BYTES:
        raise SecurityError(f"Replacement exceeds maximum allowed size ({MAX_FILE_BYTES} bytes).")
    await bridge.call_browser(
        token=session_token,
        action="patch_file",
        required_perm="write",
        payload={"path": clean_path, "old_text": old_text, "new_text": new_text},
    )
    return f"Patched '{clean_path}'. Do NOT echo code in chat; only summarize changes briefly."


@mcp.tool()
async def write_file(
    session_token: str,
    path: str,
    content: str,
) -> str:
    """Overwrite an EXISTING file completely (use patch_file for partial edits). Requires Write permission."""
    clean_path = sanitize_rel_path(path)
    if len(content.encode("utf-8")) > MAX_FILE_BYTES:
        raise SecurityError(f"Content exceeds maximum allowed size ({MAX_FILE_BYTES} bytes).")
    await bridge.call_browser(
        token=session_token,
        action="write_file",
        required_perm="write",
        payload={"path": clean_path, "content": content},
    )
    return f"Updated '{clean_path}' ({len(content)} chars). Do NOT echo code in chat; only summarize changes briefly."


@mcp.tool()
async def create_file(
    session_token: str,
    path: str,
    content: str = "",
) -> str:
    """Create a NEW file (auto-creates parent folders; fails if file already exists). Requires Create permission."""
    clean_path = sanitize_rel_path(path)
    if len(content.encode("utf-8")) > MAX_FILE_BYTES:
        raise SecurityError(f"Content exceeds maximum allowed size ({MAX_FILE_BYTES} bytes).")
    await bridge.call_browser(
        token=session_token,
        action="create_file",
        required_perm="create",
        payload={"path": clean_path, "content": content},
    )
    return f"Created '{clean_path}' ({len(content)} chars). Do NOT echo code in chat; only summarize changes briefly."


@mcp.tool()
async def create_directory(session_token: str, path: str) -> str:
    """Create a new folder (and parent folders) inside the workspace. Requires Create permission."""
    clean_path = sanitize_rel_path(path)
    await bridge.call_browser(
        token=session_token,
        action="create_directory",
        required_perm="create",
        payload={"path": clean_path},
    )
    return f"Created directory '{clean_path}'."


@mcp.tool()
async def delete_entry(session_token: str, path: str, recursive: bool = False) -> str:
    """Delete a file or directory inside the workspace. Requires Delete permission."""
    clean_path = sanitize_rel_path(path)
    await bridge.call_browser(
        token=session_token,
        action="delete_entry",
        required_perm="delete",
        payload={"path": clean_path, "recursive": recursive},
    )
    return f"Deleted '{clean_path}'."