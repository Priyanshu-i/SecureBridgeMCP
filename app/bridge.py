import asyncio
from dataclasses import dataclass, field
import secrets
from typing import Any
import uuid

from fastapi import WebSocket

from app.config import RPC_TIMEOUT_SECONDS
from app.security import SecurityError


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
    ) -> BridgeSession:
        # Fresh temporary token for every connection (144-bit entropy, 24 chars)
        token = secrets.token_urlsafe(18)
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
            self._sessions[token] = session
        return session

    async def unregister(self, token: str, session: BridgeSession | None = None) -> None:
        async with self._lock:
            current = self._sessions.get(token)
            if current is None:
                return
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
        clean_token = (token or "").strip()
        session = self._sessions.get(clean_token)
        if not session:
            raise PermissionError(
                "Invalid or expired session_token. Ask the user for the active token from their dashboard."
            )

        if not session.permissions.allowed(required_perm):
            raise SecurityError(
                f"Permission '{required_perm}' is disabled on the user's dashboard."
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
                "Timed out waiting for browser response. Ensure the LiveFolderBridge tab is open."
            ) from exc
        except Exception:
            session.pending.pop(req_id, None)
            raise


bridge = BridgeManager()