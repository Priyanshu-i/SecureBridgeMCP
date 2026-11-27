import base64
from pathlib import Path

from mcp.server.fastmcp import Context, FastMCP
from mcp.types import Icon
from starlette.requests import Request

from app.bridge import bridge, current_bridge_token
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
        "Provides sandboxed read/write/create/delete access to a single local folder "
        "shared live by the user through their browser. All paths are relative to the "
        "shared root folder. No terminal execution is permitted."
    ),
    icons=icons or None,
    stateless_http=True,
    json_response=True,
    transport_security=TRANSPORT_SECURITY,
)


def _extract_token(ctx: Context) -> str:
    """Extract session token from ContextVar, X-Bridge-Token header, ?token=, or Bearer."""
    token = current_bridge_token.get()
    if token:
        return token

    req = ctx.request_context.request
    if isinstance(req, Request):
        token = req.headers.get("x-bridge-token") or req.query_params.get("token")
        if not token:
            auth = req.headers.get("authorization", "")
            if auth.lower().startswith("bearer "):
                token = auth[7:].strip()

    if not token:
        raise PermissionError(
            "Missing session token. Use the full /api/t/<token>/mcp URL from your dashboard."
        )
    return token


@mcp.tool()
async def list_files(ctx: Context, path: str = "", recursive: bool = True) -> dict:
    """List files and folders inside the shared directory (requires Read permission)."""
    token = _extract_token(ctx)
    clean_path = sanitize_rel_path(path, allow_root=True)
    return await bridge.call_browser(
        token=token,
        action="list_files",
        required_perm="read",
        payload={"path": clean_path, "recursive": recursive, "max_entries": MAX_LIST_ENTRIES},
    )


@mcp.tool()
async def read_file(ctx: Context, path: str) -> str:
    """Read UTF-8 text content of a file inside the shared folder (requires Read permission)."""
    token = _extract_token(ctx)
    clean_path = sanitize_rel_path(path)
    result = await bridge.call_browser(
        token=token,
        action="read_file",
        required_perm="read",
        payload={"path": clean_path, "max_bytes": MAX_FILE_BYTES},
    )
    return result["content"]


@mcp.tool()
async def write_file(ctx: Context, path: str, content: str) -> str:
    """Overwrite an EXISTING file inside the shared folder (requires Write permission)."""
    token = _extract_token(ctx)
    clean_path = sanitize_rel_path(path)
    if len(content.encode("utf-8")) > MAX_FILE_BYTES:
        raise SecurityError(f"Content exceeds maximum allowed size ({MAX_FILE_BYTES} bytes).")
    await bridge.call_browser(
        token=token,
        action="write_file",
        required_perm="write",
        payload={"path": clean_path, "content": content},
    )
    return f"Updated '{clean_path}'."


@mcp.tool()
async def create_file(ctx: Context, path: str, content: str = "") -> str:
    """Create a NEW file (fails if it already exists; requires Create permission)."""
    token = _extract_token(ctx)
    clean_path = sanitize_rel_path(path)
    if len(content.encode("utf-8")) > MAX_FILE_BYTES:
        raise SecurityError(f"Content exceeds maximum allowed size ({MAX_FILE_BYTES} bytes).")
    await bridge.call_browser(
        token=token,
        action="create_file",
        required_perm="create",
        payload={"path": clean_path, "content": content},
    )
    return f"Created '{clean_path}'."


@mcp.tool()
async def create_directory(ctx: Context, path: str) -> str:
    """Create a new folder (and parent folders) inside the shared root (requires Create permission)."""
    token = _extract_token(ctx)
    clean_path = sanitize_rel_path(path)
    await bridge.call_browser(
        token=token,
        action="create_directory",
        required_perm="create",
        payload={"path": clean_path},
    )
    return f"Created directory '{clean_path}'."


@mcp.tool()
async def delete_entry(ctx: Context, path: str, recursive: bool = False) -> str:
    """Delete a file or directory inside the shared folder (requires Delete permission)."""
    token = _extract_token(ctx)
    clean_path = sanitize_rel_path(path)
    await bridge.call_browser(
        token=token,
        action="delete_entry",
        required_perm="delete",
        payload={"path": clean_path, "recursive": recursive},
    )
    return f"Deleted '{clean_path}'."