from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel

from app.bridge import BridgeSession, bridge
from app.mcp_server import mcp
from app.security import SecurityError, sanitize_rel_path
from app.terminal import execute_terminal_command

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


class TerminalRunRequest(BaseModel):
    session_token: str
    command: str
    cwd: str | None = None


@asynccontextmanager
async def lifespan(_app: FastAPI):
    async with mcp.session_manager.run():
        yield


app = FastAPI(title="Live Folder MCP Bridge", lifespan=lifespan)


@app.get("/")
async def homepage():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/health")
async def health():
    return JSONResponse({"status": "ok"})


@app.post("/api/terminal/run")
async def run_terminal_from_ui(req: TerminalRunRequest):
    try:
        result = await execute_terminal_command(
            session_token=req.session_token,
            command=req.command,
            cwd=req.cwd,
            source="ui",
        )
    except PermissionError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except SecurityError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail=str(exc)) from exc

    return JSONResponse({
        "exit_code": result.exit_code,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "cwd": result.cwd,
        "duration_ms": result.duration_ms,
        "truncated": result.truncated,
        "permissions_block": result.permissions_block,
        "snapshot": result.snapshot,
        "file_changes": [fc.to_dict() for fc in result.file_changes],
    })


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
        session = await bridge.register(websocket, folder_name, perms)

        scheme = (
            "https"
            if websocket.headers.get("x-forwarded-proto") == "https"
            or websocket.url.scheme == "wss"
            else "http"
        )
        host = websocket.headers.get("host", "localhost:8000")
        mcp_url = f"{scheme}://{host}/api/mcp"

        async with session.send_lock:
            await websocket.send_json({
                "type": "session_ready",
                "token": session.token,
                "mcp_url": mcp_url,
                "cwd": session.cwd,
                "permissions": session.permissions.to_dict(),
                "permissions_block": session.permissions.to_prompt_block(),
            })

        while True:
            msg = await websocket.receive_json()
            msg_type = msg.get("type")

            if msg_type == "ping":
                async with session.send_lock:
                    await websocket.send_json({"type": "pong"})
            elif msg_type == "permissions_update":
                await bridge.update_permissions(session.token, msg.get("permissions", {}))
            elif msg_type == "cwd_update":
                try:
                    clean_cwd = sanitize_rel_path(str(msg.get("cwd", "")), allow_root=True)
                    await bridge.update_cwd(session.token, clean_cwd)
                except SecurityError:
                    pass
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


# Permanent MCP Streamable HTTP endpoint at /api/mcp
app.mount("/api", mcp.streamable_http_app())
