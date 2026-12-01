import asyncio
from dataclasses import dataclass, field
import secrets
from typing import Any, Final
import uuid

from fastapi import WebSocket

from app.config import RPC_TIMEOUT_SECONDS
from app.security import SecurityError

INTENT_GROUPS: Final[dict[str, tuple[str, ...]]] = {
    "read": ("ls", "find", "grep", "cat", "head", "tail", "pwd", "echo", "cd", "|", "sed"),
    "create_edit": ("mkdir", "touch", "cp", "sed -i", ">", ">>", "<<"),
    "move_rename": ("mv",),
    "delete": ("rm",),
}

COMMAND_TO_GROUP: Final[dict[str, str]] = {
    cmd: group for group, cmds in INTENT_GROUPS.items() for cmd in cmds
}

PROMPT_CAPABILITIES: Final[tuple[str, ...]] = (
    "ls",
    "find",
    "grep",
    "cat",
    "head",
    "tail",
    "pwd",
    "|",
    "mkdir",
    "touch",
    "cp",
    "sed",
    "sed -i",
    ">",
    ">>",
    "<<",
    "mv",
    "rm",
)


@dataclass
class Permissions:
    read: bool = True
    create_edit: bool = True
    move_rename: bool = False
    delete: bool = False
    commands: dict[str, bool] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, raw: dict[str, Any] | None) -> "Permissions":
        data = raw or {}
        read = bool(data.get("read", True))
        if "create_edit" in data:
            create_edit = bool(data["create_edit"])
        elif "create" in data or "write" in data:
            create_edit = bool(data.get("create", False) or data.get("write", False))
        else:
            create_edit = True

        move_rename = bool(data.get("move_rename", False))
        delete = bool(data.get("delete", False))

        raw_cmds = data.get("commands")
        commands: dict[str, bool] = {}
        if isinstance(raw_cmds, dict):
            for key, val in raw_cmds.items():
                if str(key) in COMMAND_TO_GROUP:
                    commands[str(key)] = bool(val)

        return cls(
            read=read,
            create_edit=create_edit,
            move_rename=move_rename,
            delete=delete,
            commands=commands,
        )

    def allowed(self, perm: str) -> bool:
        return bool(getattr(self, perm, False))

    def allowed_capability(self, cap: str) -> bool:
        if cap in self.commands:
            return self.commands[cap]
        group = COMMAND_TO_GROUP.get(cap)
        if group is None:
            return False
        return self.allowed(group)

    def to_dict(self) -> dict[str, Any]:
        return {
            "read": self.read,
            "create_edit": self.create_edit,
            "move_rename": self.move_rename,
            "delete": self.delete,
            "commands": {
                cmd: self.allowed_capability(cmd)
                for group_cmds in INTENT_GROUPS.values()
                for cmd in group_cmds
            },
        }

    def to_prompt_block(self) -> str:
        allowed_list: list[str] = []
        disabled_list: list[str] = []
        for cap in PROMPT_CAPABILITIES:
            if self.allowed_capability(cap):
                allowed_list.append(cap)
            else:
                disabled_list.append(cap)

        allowed_str = ", ".join(allowed_list) if allowed_list else "(none)"
        disabled_str = ", ".join(disabled_list) if disabled_list else "(none)"
        return (
            "[TERMINAL PERMISSIONS]\n"
            f"Allowed Commands: {allowed_str}\n"
            f"Disabled by User: {disabled_str}\n"
            "Rule: Only use Allowed Commands. If you need a Disabled command "
            "(like deleting or moving a file), stop and ask the user to enable "
            "that permission or handle it manually."
        )


@dataclass
class BridgeSession:
    token: str
    websocket: WebSocket
    folder_name: str = ""
    permissions: Permissions = field(default_factory=Permissions)
    cwd: str = ""
    open_folders: set[str] = field(default_factory=lambda: {""})
    pending: dict[str, asyncio.Future[Any]] = field(default_factory=dict)
    send_lock: asyncio.Lock = field(default_factory=asyncio.Lock)


class BridgeManager:
    def __init__(self) -> None:
        self._sessions: dict[str, BridgeSession] = {}
        self._lock = asyncio.Lock()

    async def register(
        self,
        websocket: WebSocket,
        folder_name: str,
        perms: dict[str, Any],
    ) -> BridgeSession:
        # Fresh temporary token for every connection (144-bit entropy, 24 chars)
        token = secrets.token_urlsafe(18)
        session = BridgeSession(
            token=token,
            websocket=websocket,
            folder_name=folder_name,
            permissions=Permissions.from_dict(perms),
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

    def get_session(self, token: str) -> BridgeSession:
        clean_token = (token or "").strip()
        session = self._sessions.get(clean_token)
        if not session:
            raise PermissionError(
                "Invalid or expired session_token. Ask the user for the active token from their dashboard."
            )
        return session

    async def update_permissions(self, token: str, perms: dict[str, Any]) -> None:
        session = self._sessions.get(token)
        if not session:
            return
        session.permissions = Permissions.from_dict(perms)

    async def update_cwd(self, token: str, cwd: str) -> None:
        session = self._sessions.get(token)
        if not session:
            return
        session.cwd = cwd
        if cwd:
            parts = cwd.split("/")
            for i in range(1, len(parts) + 1):
                session.open_folders.add("/".join(parts[:i]))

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

    async def emit_event(self, token: str, event_type: str, data: dict[str, Any]) -> None:
        session = self._sessions.get((token or "").strip())
        if not session:
            return
        try:
            async with session.send_lock:
                await session.websocket.send_json({
                    "type": event_type,
                    **data,
                })
        except Exception:
            pass

    async def call_browser(
        self,
        token: str,
        action: str,
        required_perm: str | None,
        payload: dict[str, Any],
    ) -> Any:
        session = self.get_session(token)

        if required_perm and not session.permissions.allowed(required_perm):
            raise SecurityError(
                f"Permission '{required_perm}' is disabled on the user's dashboard."
            )

        req_id = uuid.uuid4().hex
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[Any] = loop.create_future()
        session.pending[req_id] = fut

        try:
            async with session.send_lock:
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
