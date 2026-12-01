import os
from mcp.server.transport_security import TransportSecuritySettings

# Comma-separated hostnames, e.g. "localhost:*,127.0.0.1:*,mcp.yourdomain.com,mcp.yourdomain.com:*"
_raw_hosts = os.getenv("MCP_ALLOWED_HOSTS", "localhost:*,127.0.0.1:*")
ALLOWED_HOSTS = [h.strip() for h in _raw_hosts.split(",") if h.strip()]

_raw_origins = os.getenv("MCP_ALLOWED_ORIGINS", "http://localhost:*,http://127.0.0.1:*")
ALLOWED_ORIGINS = [o.strip() for o in _raw_origins.split(",") if o.strip()]

ENABLE_DNS_REBINDING = os.getenv("MCP_DNS_REBINDING_PROTECTION", "true").lower() == "true"

TRANSPORT_SECURITY = TransportSecuritySettings(
    enable_dns_rebinding_protection=ENABLE_DNS_REBINDING,
    allowed_hosts=ALLOWED_HOSTS,
    allowed_origins=ALLOWED_ORIGINS,
)

# Safety limits
MAX_FILE_BYTES = int(os.getenv("MAX_FILE_BYTES", str(2 * 1024 * 1024)))  # 2 MB
RPC_TIMEOUT_SECONDS = float(os.getenv("RPC_TIMEOUT_SECONDS", "15.0"))
MAX_LIST_ENTRIES = int(os.getenv("MAX_LIST_ENTRIES", "500"))
TERMINAL_OUTPUT_LIMIT = int(os.getenv("TERMINAL_OUTPUT_LIMIT", "10000"))