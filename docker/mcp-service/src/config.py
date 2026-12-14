"""Application configuration for the Anki MCP Service."""

import contextlib
import os
import secrets
import tempfile
from dataclasses import dataclass, field
from typing import List, Tuple

PLACEHOLDER_PREFIX = "replace-with"
MIN_SECRET_LENGTH = 8

# Deployment-owned secret material, persisted inside the data volume so
# zero-touch deployments (no SESSION_SECRET in the environment) still get a
# stable secret that survives restarts.
SESSION_SECRET_FILENAME = ".session_secret"


def _env_str(name: str, default: str) -> str:
    return os.getenv(name, default)


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name, str(default))
    try:
        return int(raw)
    except ValueError:
        raise ValueError(f"{name} must be an integer, got: {raw!r}")


def _env_int_min(name: str, default: int, minimum: int) -> int:
    value = _env_int(name, default)
    if value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got: {value}")
    return value


def _env_int_range(name: str, default: int, minimum: int, maximum: int) -> int:
    value = _env_int(name, default)
    if value < minimum or value > maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}, got: {value}")
    return value


def _env_bool(name: str, default: bool) -> bool:
    return os.getenv(name, str(default)).strip().lower() in ("true", "1", "yes")


def _env_choice(name: str, default: str, choices: Tuple[str, ...]) -> str:
    value = os.getenv(name, default).strip().lower()
    if value not in choices:
        raise ValueError(f"{name} must be one of {list(choices)}, got: {value!r}")
    return value


def _is_placeholder(value: str) -> bool:
    return value.strip().lower().startswith(PLACEHOLDER_PREFIX)


@dataclass(frozen=True)
class Settings:
    mcp_host: str = field(default_factory=lambda: _env_str("MCP_HOST", "0.0.0.0"))
    mcp_port: int = field(default_factory=lambda: _env_int_range("MCP_PORT", 8000, 1, 65535))
    mcp_path: str = field(default_factory=lambda: _env_str("MCP_PATH", "/mcp"))
    maintenance_mode: bool = field(default_factory=lambda: _env_bool("MAINTENANCE_MODE", False))
    log_level: str = field(default_factory=lambda: _env_str("LOG_LEVEL", "INFO").upper())
    # Multi-user settings (Task 1 auth model):
    session_secret: str = field(default_factory=lambda: _env_str("SESSION_SECRET", "").strip())
    data_encryption_key: str = field(
        default_factory=lambda: _env_str("DATA_ENCRYPTION_KEY", "").strip()
    )
    data_dir: str = field(default_factory=lambda: _env_str("DATA_DIR", "/data") or "/data")
    users_file: str = field(default_factory=lambda: _env_str("USERS_FILE", ""))
    admin_username: str = field(default_factory=lambda: _env_str("ADMIN_USERNAME", "").strip())
    admin_password: str = field(default_factory=lambda: _env_str("ADMIN_PASSWORD", ""))
    idle_timeout_minutes: int = field(default_factory=lambda: _env_int_min("IDLE_TIMEOUT_MINUTES", 15, 1))
    max_open_collections: int = field(default_factory=lambda: _env_int_min("MAX_OPEN_COLLECTIONS", 5, 1))
    max_concurrent_syncs: int = field(default_factory=lambda: _env_int_min("MAX_CONCURRENT_SYNCS", 2, 1))
    backup_retention: int = field(default_factory=lambda: _env_int_min("BACKUP_RETENTION", 20, 1))
    # /mcp streamable-HTTP session-table posture (audit fix): the multi-user
    # transport must not float on the SDK wheel's defaults (10,000 sessions /
    # 1800s idle). Sized for this deployment's small user population, owner-
    # configurable via env; values <= 0 are refused at Settings construction.
    mcp_max_sessions: int = field(default_factory=lambda: _env_int_min("MCP_MAX_SESSIONS", 64, 1))
    mcp_max_sessions_per_user: int = field(default_factory=lambda: _env_int_min("MCP_MAX_SESSIONS_PER_USER", 16, 1))
    mcp_session_idle_timeout: int = field(default_factory=lambda: _env_int_min("MCP_SESSION_IDLE_TIMEOUT", 1800, 1))
    mcp_max_body_bytes: int = field(default_factory=lambda: _env_int_min("MCP_MAX_BODY_BYTES", 24 * 1024 * 1024, 1024))
    media_max_bytes: int = field(default_factory=lambda: _env_int_min("MEDIA_MAX_BYTES", 16 * 1024 * 1024, 1024))
    public_base_url: str = field(default_factory=lambda: _env_str("PUBLIC_BASE_URL", "").strip().rstrip("/"))
    allowed_hosts: str = field(default_factory=lambda: _env_str("ALLOWED_HOSTS", "").strip())
    max_user_storage_mb: int = field(default_factory=lambda: _env_int_min("MAX_USER_STORAGE_MB", 2048, 1))
    max_user_media_files: int = field(default_factory=lambda: _env_int_min("MAX_USER_MEDIA_FILES", 25000, 1))
    health_min_free_mb: int = field(default_factory=lambda: _env_int_min("HEALTH_MIN_FREE_MB", 100, 0))
    deleted_archive_retention_days: int = field(
        default_factory=lambda: _env_int_min("DELETED_ARCHIVE_RETENTION_DAYS", 30, 0)
    )
    # Pre-tool AnkiWeb sync: run a full two-way sync with AnkiWeb ahead of
    # every MCP tool call — pulling the account's remote state so tools
    # always operate on current data AND pushing the local changes made
    # since the last window (Anki's protocol has no pull-only delta sync).
    # Fail-open (a failed pre-sync never blocks the tool — it proceeds on
    # local data) and throttled per user: the FIRST tool call in a cooldown
    # window syncs, the rest run on local data until the window expires
    # (default 30 minutes; 0 = sync before every call). Only applies to
    # accounts with saved AnkiWeb credentials; disable entirely with
    # SYNC_BEFORE_TOOLS=false (mutations then stay local until an explicit
    # sync_collection).
    sync_before_tools: bool = field(default_factory=lambda: _env_bool("SYNC_BEFORE_TOOLS", True))
    sync_before_tools_ttl_seconds: int = field(
        default_factory=lambda: _env_int_min("SYNC_BEFORE_TOOLS_TTL_SECONDS", 1800, 0)
    )
    # Policy when AnkiWeb returns FULL_SYNC (schema/deck divergence) without an
    # explicit full_sync_direction:
    # - "download" (default): safely auto-download from AnkiWeb if and only if
    #   the local collection has no unsynced local changes, after taking a
    #   protected "pre-full-download" safety backup and checking the cooldown
    #   and 24h circuit breaker.
    # - "prompt": always refuse and require an explicit direction choice.
    anki_sync_mismatch_policy: str = field(
        default_factory=lambda: _env_choice("ANKI_SYNC_MISMATCH_POLICY", "download", ("download", "prompt"))
    )
    anki_full_download_cooldown_seconds: int = field(
        default_factory=lambda: _env_int_min("ANKI_FULL_DOWNLOAD_COOLDOWN_SECONDS", 900, 0)
    )
    anki_full_download_max_per_24h: int = field(
        default_factory=lambda: _env_int_min("ANKI_FULL_DOWNLOAD_MAX_PER_24H", 2, 0)
    )
    # Comma-separated proxy IPs or CIDRs whose X-Forwarded-For header is trusted
    # when deriving the client IP (rate limiting). Default trusts only loopback.
    # Behind cloudflared/Traefik, set this strictly to your dedicated proxy IP or
    # internal bridge subnet — never "*" or broad RFC 1918 ranges on shared hosts
    # (a spoofed header lets co-located peers rotate rate-limit identities).
    forwarded_allow_ips: str = field(default_factory=lambda: _env_str("FORWARDED_ALLOW_IPS", "127.0.0.1"))

    def __post_init__(self):
        if (
            not isinstance(self.mcp_port, int)
            or isinstance(self.mcp_port, bool)
            or not (1 <= self.mcp_port <= 65535)
        ):
            raise ValueError(f"MCP_PORT must be between 1 and 65535, got: {self.mcp_port!r}")
        stripped_mcp = (self.mcp_path or "").strip().strip("/")
        normalized_mcp = f"/{stripped_mcp}" if stripped_mcp else "/"
        if normalized_mcp != self.mcp_path:
            object.__setattr__(self, "mcp_path", normalized_mcp)
        # Derive users_file from data_dir instead of double-reading the
        # environment; an explicit USERS_FILE always wins.
        if not self.users_file:
            object.__setattr__(self, "users_file", os.path.join(self.data_dir, "users.json"))


def validate_deployment_config(settings: Settings) -> List[str]:
    """Return fatal configuration problems. An empty list means safe to start.

    Auth is per-user (MCP tokens live in the user store) and needs no legacy
    configuration. SESSION_SECRET is fail-closed — without it the service must
    not start.
    """
    problems: List[str] = []
    if not settings.session_secret:
        problems.append(
            "SESSION_SECRET is not set. The service refuses to start without a session "
            "secret (per-user sessions cannot be signed). Generate one with: openssl rand -hex 24"
        )
    elif _is_placeholder(settings.session_secret):
        problems.append(
            "SESSION_SECRET is still the .env.example placeholder. "
            "Generate a real secret with: openssl rand -hex 24"
        )
    elif len(settings.session_secret) < MIN_SECRET_LENGTH:
        problems.append(
            f"SESSION_SECRET is too short (minimum {MIN_SECRET_LENGTH} characters). "
            "Generate a strong secret with: openssl rand -hex 24"
        )

    if settings.data_encryption_key:
        if _is_placeholder(settings.data_encryption_key):
            problems.append(
                "DATA_ENCRYPTION_KEY is still a placeholder value. "
                "Generate a real secret with: openssl rand -hex 24"
            )
        elif len(settings.data_encryption_key) < MIN_SECRET_LENGTH:
            problems.append(
                f"DATA_ENCRYPTION_KEY is too short (minimum {MIN_SECRET_LENGTH} characters). "
                "Generate a strong secret with: openssl rand -hex 24"
            )
    return problems


def get_settings() -> Settings:
    """Return an immutable snapshot of configuration, read from the environment at call time."""
    return Settings()


def get_encryption_secret(settings: Settings) -> str:
    """Return the at-rest encryption secret (DATA_ENCRYPTION_KEY or SESSION_SECRET)."""
    return settings.data_encryption_key or settings.session_secret


def load_or_create_session_secret(data_dir: str) -> Tuple[str, str]:
    """Return ``(secret, path)`` for this deployment's session secret.

    Zero-touch deployments omit SESSION_SECRET; the service then provisions
    its own secret once (atomic write, mode 0600) inside the data volume and
    reuses it on every boot, so issued sessions survive restarts. An existing
    file always wins — regeneration only happens when the file is absent.

    Raises OSError when the data directory cannot be written; main() surfaces
    that as a fatal problem (the caller must not run with a volatile secret).
    """
    path = os.path.join(data_dir, SESSION_SECRET_FILENAME)
    try:
        with open(path, encoding="utf-8") as f:
            existing = f.read().strip()
        if existing:
            return existing, path
    except FileNotFoundError:
        pass

    secret = secrets.token_hex(24)
    os.makedirs(data_dir, exist_ok=True)
    temp_fd, temp_path = tempfile.mkstemp(
        dir=data_dir, prefix=".session_secret_", suffix=".tmp"
    )
    try:
        with os.fdopen(temp_fd, "w", encoding="utf-8") as f:
            f.write(secret + "\n")
            f.flush()
            os.fsync(f.fileno())
        # mkstemp already creates the file 0o600; re-assert against umask oddities.
        os.chmod(temp_path, 0o600)
        os.replace(temp_path, path)
    except Exception:
        with contextlib.suppress(OSError):
            os.remove(temp_path)
        raise
    return secret, path
