import asyncio
from contextvars import ContextVar
from dataclasses import dataclass, field
import re
import secrets
from typing import Any
import uuid

from fastapi import WebSocket

from app.config import RPC_TIMEOUT_SECONDS
from app.security import SecurityError

_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{24,128}$")

# Shared between PathTokenMiddleware (main.py) and _extract_token (mcp_server.py)
current_bridge_token: ContextVar[str | None] = ContextVar("current_bridge_token", default=None)


@dataclass
class Permissions:
    read: bool = True
    write: bool = False
    create: bool = False
    delete: bool = False

    def allowed(self, perm: str) -> bool:
        return bool(getattr(self, perm, False))


@dataclass
class BridgeSession:
    token: str
    websocket: WebSocket
    folder_name: str = ""
    permissions: Permissions = field(default_factory=Permissions)
    pending: dict[str, asyncio.Future[Any]] = field(default_factory=dict)


class BridgeManager:
    def __init__(self) -> None:
        self._sessions: dict[str, BridgeSession] = {}
        self._lock = asyncio.Lock()

    async def register(
        self,
        websocket: WebSocket,
        folder_name: str,
        perms: dict[str, bool],
        requested_token: str | None = None,
    ) -> BridgeSession:
        token = (
            requested_token
            if requested_token and _TOKEN_RE.match(requested_token)
            else secrets.token_urlsafe(32)
        )
        session = BridgeSession(
            token=token,
            websocket=websocket,
            folder_name=folder_name,
            permissions=Permissions(
                read=bool(perms.get("read", True)),
                write=bool(perms.get("write", False)),
                create=bool(perms.get("create", False)),
                delete=bool(perms.get("delete", False)),
            ),
        )
        async with self._lock:
            old = self._sessions.get(token)
            self._sessions[token] = session
        if old:
            for fut in old.pending.values():
                if not fut.done():
                    fut.set_exception(ConnectionError("Replaced by a newer browser session."))
            old.pending.clear()
        return session

    async def unregister(self, token: str, session: BridgeSession | None = None) -> None:
        async with self._lock:
            current = self._sessions.get(token)
            if current is None:
                return
            # Only remove if this exact session is still the active one
            if session is not None and current is not session:
                return
            self._sessions.pop(token, None)

        for fut in current.pending.values():
            if not fut.done():
                fut.set_exception(ConnectionError("Browser disconnected."))
        current.pending.clear()

    async def update_permissions(self, token: str, perms: dict[str, bool]) -> None:
        session = self._sessions.get(token)
        if not session:
            return
        session.permissions = Permissions(
            read=bool(perms.get("read", False)),
            write=bool(perms.get("write", False)),
            create=bool(perms.get("create", False)),
            delete=bool(perms.get("delete", False)),
        )

    def resolve_rpc(
        self,
        token: str,
        req_id: str,
        ok: bool,
        result: Any = None,
        error: str | None = None,
    ) -> None:
        session = self._sessions.get(token)
        if not session:
            return
        fut = session.pending.pop(req_id, None)
        if not fut or fut.done():
            return
        if ok:
            fut.set_result(result)
        else:
            fut.set_exception(RuntimeError(error or "Browser operation failed."))

    async def call_browser(
        self,
        token: str,
        action: str,
        required_perm: str,
        payload: dict[str, Any],
    ) -> Any:
        session = self._sessions.get(token)
        if not session:
            raise PermissionError(
                "Invalid or disconnected session token. Reconnect your folder on the homepage."
            )

        if not session.permissions.allowed(required_perm):
            raise SecurityError(
                f"Permission '{required_perm}' is currently disabled on the host dashboard."
            )

        req_id = uuid.uuid4().hex
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[Any] = loop.create_future()
        session.pending[req_id] = fut

        try:
            await session.websocket.send_json({
                "type": "rpc_request",
                "req_id": req_id,
                "action": action,
                "payload": payload,
            })
            return await asyncio.wait_for(fut, timeout=RPC_TIMEOUT_SECONDS)
        except asyncio.TimeoutError as exc:
            session.pending.pop(req_id, None)
            raise TimeoutError(
                "Timed out waiting for browser response. Ensure the Live Folder tab is open."
            ) from exc
        except Exception:
            session.pending.pop(req_id, None)
            raise


bridge = BridgeManager()