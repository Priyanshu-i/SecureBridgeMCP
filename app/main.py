from contextlib import asynccontextmanager
from pathlib import Path
import re

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse

from app.bridge import BridgeSession, bridge, current_bridge_token
from app.mcp_server import mcp

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
_PATH_TOKEN_RE = re.compile(r"^/api/t/([A-Za-z0-9_-]{24,128})(/mcp(?:/.*)?)$")


class PathTokenMiddleware:
    """Rewrites /api/t/<token>/mcp -> /api/mcp and binds token to ContextVar + header."""

    def __init__(self, asgi_app):
        self.asgi_app = asgi_app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.asgi_app(scope, receive, send)
            return

        match = _PATH_TOKEN_RE.match(scope.get("path", ""))
        if not match:
            await self.asgi_app(scope, receive, send)
            return

        token = match.group(1)
        new_path = f"/api{match.group(2)}"

        scope = dict(scope)
        scope["path"] = new_path
        scope["raw_path"] = new_path.encode("latin-1")
        headers = [
            (k, v) for k, v in scope.get("headers", []) if k.lower() != b"x-bridge-token"
        ]
        headers.append((b"x-bridge-token", token.encode("latin-1")))
        scope["headers"] = headers

        ctx_token = current_bridge_token.set(token)
        try:
            await self.asgi_app(scope, receive, send)
        finally:
            current_bridge_token.reset(ctx_token)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    async with mcp.session_manager.run():
        yield


app = FastAPI(title="Live Folder MCP Bridge", lifespan=lifespan)
app.add_middleware(PathTokenMiddleware)


@app.get("/")
async def homepage():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/health")
async def health():
    return JSONResponse({"status": "ok"})


@app.websocket("/ws/bridge")
async def websocket_bridge(websocket: WebSocket):
    await websocket.accept()
    session: BridgeSession | None = None
    try:
        init_msg = await websocket.receive_json()
        if init_msg.get("type") != "init":
            await websocket.close(code=1008, reason="Expected init message")
            return

        folder_name = str(init_msg.get("folder_name", "workspace"))[:120]
        perms = init_msg.get("permissions", {})
        session = await bridge.register(
            websocket,
            folder_name,
            perms,
            requested_token=init_msg.get("token"),
        )

        scheme = (
            "https"
            if websocket.headers.get("x-forwarded-proto") == "https"
            or websocket.url.scheme == "wss"
            else "http"
        )
        host = websocket.headers.get("host", "localhost:8000")
        mcp_url = f"{scheme}://{host}/api/t/{session.token}/mcp"

        await websocket.send_json({
            "type": "session_ready",
            "token": session.token,
            "mcp_url": mcp_url,
        })

        while True:
            msg = await websocket.receive_json()
            msg_type = msg.get("type")

            if msg_type == "ping":
                await websocket.send_json({"type": "pong"})
            elif msg_type == "permissions_update":
                await bridge.update_permissions(session.token, msg.get("permissions", {}))
            elif msg_type == "rpc_response":
                bridge.resolve_rpc(
                    token=session.token,
                    req_id=msg["req_id"],
                    ok=bool(msg.get("ok")),
                    result=msg.get("result"),
                    error=msg.get("error"),
                )
    except WebSocketDisconnect:
        pass
    finally:
        if session is not None:
            await bridge.unregister(session.token, session)


# Mount MCP Streamable HTTP endpoint at /api/mcp
app.mount("/api", mcp.streamable_http_app())