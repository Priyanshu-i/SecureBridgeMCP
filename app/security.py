import fnmatch
from typing import Final

BLOCKED_SEGMENTS: Final[set[str]] = {
    ".git",
    ".svn",
    ".hg",
    ".ssh",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
}

BLOCKED_FILE_PATTERNS: Final[tuple[str, ...]] = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "id_rsa*",
    "id_ed25519*",
    ".npmrc",
    ".pypirc",
)


class SecurityError(ValueError):
    """Raised when a path or operation violates sandbox policy."""


def sanitize_rel_path(raw_path: str, *, allow_root: bool = False) -> str:
    """Validate and normalize a relative POSIX path inside the shared folder."""
    if "\x00" in raw_path:
        raise SecurityError("Null byte not allowed in path.")

    normalized = raw_path.strip().replace("\\", "/")

    if normalized in ("", ".", "/"):
        if allow_root:
            return ""
        raise SecurityError("A file or directory path is required.")

    if normalized.startswith("/") or ":" in normalized:
        raise SecurityError("Absolute paths and drive letters are forbidden.")

    parts = [p for p in normalized.split("/") if p != ""]
    if not parts:
        if allow_root:
            return ""
        raise SecurityError("Invalid empty path.")

    for segment in parts:
        if segment in (".", ".."):
            raise SecurityError("Path traversal ('..' or '.') is forbidden.")
        lower = segment.lower()
        if lower in BLOCKED_SEGMENTS:
            raise SecurityError(f"Access to '{segment}' is blocked by security policy.")
        for pattern in BLOCKED_FILE_PATTERNS:
            if fnmatch.fnmatch(lower, pattern):
                raise SecurityError(f"Access to sensitive file '{segment}' is blocked.")

    return "/".join(parts)