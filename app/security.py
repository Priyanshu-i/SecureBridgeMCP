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

DEFAULT_IGNORE_SEGMENTS: Final[set[str]] = set(BLOCKED_SEGMENTS)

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


def is_blocked_segment(segment: str) -> bool:
    """Return True if a path segment is blocked by security policy."""
    return segment.lower() in BLOCKED_SEGMENTS


def is_blocked_file(filename: str) -> bool:
    """Return True if a filename matches a blocked sensitive file pattern."""
    lower = filename.lower()
    return any(fnmatch.fnmatch(lower, pattern) for pattern in BLOCKED_FILE_PATTERNS)


def _validate_segments(parts: list[str]) -> list[str]:
    cleaned: list[str] = []
    for segment in parts:
        if segment == "..":
            raise SecurityError("Path traversal ('..') is forbidden.")
        if segment == ".":
            continue
        if is_blocked_segment(segment):
            raise SecurityError(f"Access to '{segment}' is blocked by security policy.")
        if is_blocked_file(segment):
            raise SecurityError(f"Access to sensitive file '{segment}' is blocked.")
        cleaned.append(segment)
    return cleaned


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
    cleaned = _validate_segments(parts)
    if not cleaned:
        if allow_root:
            return ""
        raise SecurityError("Invalid empty path.")

    return "/".join(cleaned)


def resolve_sandbox_path(
    raw_path: str,
    cwd: str = "",
    *,
    allow_root: bool = False,
) -> str:
    """Resolve a user/agent path relative to `cwd` while enforcing strict sandbox confinement."""
    if "\x00" in raw_path:
        raise SecurityError("Null byte not allowed in path.")

    normalized = raw_path.strip().replace("\\", "/")
    clean_cwd = sanitize_rel_path(cwd, allow_root=True) if cwd else ""

    if normalized == "/":
        if allow_root:
            return ""
        raise SecurityError("A file or directory path is required.")

    if normalized.startswith("/") or ":" in normalized:
        raise SecurityError("Absolute paths and drive letters are forbidden.")

    if normalized in ("", "."):
        if clean_cwd:
            return clean_cwd
        if allow_root:
            return ""
        raise SecurityError("A file or directory path is required.")

    rel_parts = [p for p in normalized.split("/") if p != ""]
    validated_rel = _validate_segments(rel_parts)

    base_parts = [p for p in clean_cwd.split("/") if p] if clean_cwd else []
    combined = base_parts + validated_rel
    if not combined:
        if allow_root:
            return ""
        raise SecurityError("A file or directory path is required.")

    return "/".join(combined)
