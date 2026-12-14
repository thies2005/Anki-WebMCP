"""Main entrypoint for Anki MCP Service."""

import asyncio
import anyio
from contextlib import asynccontextmanager, suppress
import functools
import hashlib
import html
import hmac
import json
import logging
import math
import os
import secrets
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlparse
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.context import Context
from mcp.types import ToolAnnotations
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import FormData, MutableHeaders
from starlette.formparsers import MultiPartException
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.requests import Request
from starlette.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    RedirectResponse,
    Response,
)
import uvicorn

from .auth import AuthMiddleware
from .collections import CollectionRegistry
from .config import (
    Settings,
    _env_int,
    get_encryption_secret,
    get_settings,
    load_or_create_session_secret,
    validate_deployment_config,
)
from .logging_util import redact_string, setup_logging
from .models import (
    AddNotesInput,
    AddNoteTypeFieldInput,
    AddNoteTypeTemplateInput,
    AddTagsInput,
    AnswerCardInput,
    BuryCardsInput,
    ChangeNoteTypeInput,
    CreateDeckInput,
    CreateNoteTypeInput,
    DeleteDeckInput,
    DeleteMediaInput,
    DeleteNoteTypeInput,
    DECK_CONFIG_UPDATE_KEYS,
    DeleteNotesInput,
    FindAndReplaceInput,
    FindCardsInput,
    FindDuplicatesInput,
    GetCardInput,
    GetDeckConfigInput,
    GetMediaInput,
    GetNoteInput,
    GetNoteTypeInput,
    GetNotesInput,
    ListMediaInput,
    MoveCardsInput,
    PreviewNoteTypeChangeInput,
    RemoveNoteTypeFieldInput,
    RemoveNoteTypeTemplateInput,
    RemoveTagsInput,
    RenameDeckInput,
    RenameNoteTypeFieldInput,
    RepositionNewCardsInput,
    RepositionNoteTypeFieldInput,
    RepositionNoteTypeTemplateInput,
    RestoreNoteTypeToStockInput,
    ReviewQueueInput,
    SearchNotesInput,
    SetCardFlagsInput,
    SetDueDateInput,
    StoreMediaInput,
    SuspendCardsInput,
    SyncCollectionInput,
    TemplateInput,
    TemplateUpdateInput,
    UnburyCardsInput,
    UpdateDeckConfigInput,
    UpdateNoteFieldsInput,
    UpdateNoteTypeInput,
)
from .oauth import OAuthStore, add_oauth_routes
from .sync_manager import EXPLICIT_SYNC_ACQUIRE_TIMEOUT_SECONDS, SyncManager
from .tools import cards as cards_tools
from .tools import decks as deck_tools
from .tools import media as media_tools
from .tools import notes as note_tools
from .tools import notetypes as notetype_tools
from .tools import stats as stats_tools
from .tools import sync as sync_tools
from .toollog import ToolUsageLogger
from .toolpolicy import ToolPolicyStore, matching_rule, parse_pattern_text
from .users import MIN_PASSWORD_LENGTH, USERNAME_RE, User, UserStore
from .webauth import (
    SESSION_COOKIE_NAME,
    SESSION_TTL_SECONDS,
    LoginRateLimiter,
    issue_csrf,
    issue_session,
    secure_cookies_enabled,
    session_issued_before,
    verify_csrf,
    verify_session,
)
from .webflash import (
    FLASH_COOKIE_NAME,
    FLASH_TTL_SECONDS,
    MAX_FLASH_MESSAGE_CHARS,
    issue_flash,
    verify_flash,
)

# Interval between idle-collection sweeps (brief: close idle collections every minute).
COLLECTION_IDLE_SWEEP_SECONDS = 60.0

# Per-user cooldown between repeated portal sync / test / backup actions (SEC-09).
PORTAL_ACTION_COOLDOWN_SECONDS = 3.0

# Newest snapshots shown in the portal's Version history table; older ones are
# summarised in one muted "+N older" line (they stay downloadable on disk).
BACKUP_LIST_LIMIT = 20

# Standing guidance returned in the MCP initialize handshake. Connected models
# (claude.ai, Perplexity, ...) never see the server's source; without this
# they have no way to learn the sync contract — including that the pre-tool
# step PUSHES pending local changes to AnkiWeb (Anki's protocol has no
# pull-only delta sync).
SERVER_INSTRUCTIONS = (
    "Before every tool call this server runs a full two-way sync with "
    "AnkiWeb (at most once per SYNC_BEFORE_TOOLS_TTL_SECONDS window), so "
    "data from other devices is current AND changes made through these "
    "tools are pushed to AnkiWeb automatically - the pre-tool step is not "
    "a pull-only operation. This applies only to accounts with AnkiWeb "
    "credentials saved in the web portal (without credentials, tools run "
    "on the local copy and nothing is pushed). Mutating tools (notes, "
    "decks, cards, tags, note types, media, answering reviews) write to "
    "this server's local copy; that copy reaches AnkiWeb via the next "
    "pre-tool sync (within one TTL window), or immediately by calling "
    "sync_collection, which runs the same two-way sync on demand. To keep "
    "changes local until an explicit sync instead, the admin can set "
    "SYNC_BEFORE_TOOLS=false, or a tool rule can disable sync_collection "
    "for the account (set on the web portal's Tools page). "
    "sync_collection requires AnkiWeb credentials saved in the web portal's "
    "account settings. Review tools are deck-scoped: pass deck to "
    "get_review_queue to review a specific deck (subdecks included; without "
    "it the currently selected deck is used, which is 'Default' and usually "
    "empty on a fresh collection); answer_card can answer any card currently "
    "due in its own deck."
)

# Appended to every mutating tool's description so the sync contract (an
# automatic two-way push, not a local-only hold) also reaches clients that
# ignore the initialize instructions.
LOCAL_UNTIL_SYNCED_SUFFIX = (
    " Local changes are pushed to AnkiWeb automatically by the next"
    " pre-tool two-way sync (at most one SYNC_BEFORE_TOOLS_TTL_SECONDS"
    " window later) or immediately by sync_collection."
)

# MCP tool annotations (advisory hints clients may consult for permissioning
# and confirmation UX). Reads declare readOnlyHint; sync_collection gets an
# explicit readOnlyHint=False because a two-way sync writes to AnkiWeb; the
# remaining mutators stay unannotated since the spec defaults
# (readOnlyHint=false, destructiveHint=true) already describe them. Pinned by
# tests against tools/list: a newly added tool must join one of the three
# buckets (annotated read / MUTATING_TOOLS / sync-like) or the annotation
# test fails.
_READ_ONLY_HINT = ToolAnnotations(read_only_hint=True)
_MUTATING_HINT = ToolAnnotations(read_only_hint=False)
_DESTRUCTIVE_HINT = ToolAnnotations(read_only_hint=False, destructive_hint=True)
_IDEMPOTENT_WRITE_HINT = ToolAnnotations(
    read_only_hint=False, destructive_hint=False, idempotent_hint=True
)
_NON_DESTRUCTIVE_WRITE_HINT = ToolAnnotations(read_only_hint=False, destructive_hint=False)

# Reference grouping of every registered tool, for the portal/admin rule UIs.
# Pinned by tests against tools/list so a renamed or newly added tool cannot
# silently drop out of the disablement UI.
TOOL_REFERENCE_GROUPS: List[Tuple[str, List[str]]] = [
    ("Decks", [
        "list_decks", "create_deck", "rename_deck", "delete_deck",
        "get_deck_config", "update_deck_config",
    ]),
    ("Notes", [
        "search_notes", "get_note", "get_notes", "add_notes", "update_note_fields",
        "add_tags", "remove_tags", "list_tags", "delete_notes", "find_and_replace",
        "find_duplicates",
    ]),
    ("Note types", [
        "list_note_types", "create_note_type", "get_note_type", "update_note_type",
        "add_note_type_field", "remove_note_type_field", "rename_note_type_field",
        "reposition_note_type_field", "add_note_type_template",
        "remove_note_type_template", "reposition_note_type_template",
        "delete_note_type", "restore_note_type_to_stock", "preview_note_type_change",
        "change_note_type",
    ]),
    ("Cards", [
        "find_cards", "get_card", "suspend_cards", "unsuspend_cards",
        "set_due_date", "move_cards", "set_card_flags", "bury_cards",
        "unbury_cards", "reposition_new_cards",
    ]),
    ("Review", ["get_review_queue", "answer_card"]),
    ("Media", ["store_media_file", "get_media_file", "list_media_files", "delete_media_file"]),
    ("Sync & stats", ["get_collection_stats", "get_sync_status", "sync_collection"]),
]


def _tool_status_chip(tool_name: str, global_patterns: List[str], user_patterns: List[str]) -> str:
    """Live Enabled/Disabled chip for the tools reference table."""
    rule = matching_rule(tool_name, global_patterns)
    if rule is not None:
        return (
            '<span class="chip off-global">disabled: global rule '
            f"{html.escape(rule)}</span>"
        )
    rule = matching_rule(tool_name, user_patterns)
    if rule is not None:
        return (
            '<span class="chip off-user">disabled: your rule '
            f"{html.escape(rule)}</span>"
        )
    return '<span class="chip on">enabled</span>'

# Globals initialized in factory
settings: Settings = get_settings()
logger: logging.Logger = setup_logging(settings.log_level)
_init_enc_secret = get_encryption_secret(settings)
# Per-user account store: MCP tokens and AnkiWeb credentials.
user_store: UserStore = UserStore(
    settings.users_file,
    encryption_secret=_init_enc_secret or None,
    bootstrap_credentials_path=os.path.join(settings.data_dir, "initial-admin-password.txt"),
    require_encryption=bool(_init_enc_secret),
)
# Per-user collection registry (Task 3): opened lazily per user; construction does no I/O.
collection_registry: CollectionRegistry = CollectionRegistry(
    data_dir=settings.data_dir,
    idle_timeout_minutes=settings.idle_timeout_minutes,
    max_open_collections=settings.max_open_collections,
    max_concurrent_syncs=settings.max_concurrent_syncs,
    backup_retention=settings.backup_retention,
    max_user_storage_bytes=settings.max_user_storage_mb * 1024 * 1024,
    max_user_media_files=settings.max_user_media_files,
)
# Write-safety + explicit sync coordination on top of the registry.
sync_manager: SyncManager = SyncManager(collection_registry, user_store, settings)
login_rate_limiter: LoginRateLimiter = LoginRateLimiter()


def _tool_error_response(exc: Exception) -> Dict[str, Any]:
    """Convert expected collection-layer failures into structured tool output.

    Letting these propagate triggers the MCP SDK's generic
    "Error executing tool <name>" mask, hiding the root cause from clients.
    """
    return {
        "success": False,
        "error": redact_string(str(exc)),
        "error_type": type(exc).__name__,
    }


def _username_from_context(ctx: Context) -> Optional[str]:
    """The authenticated username for THIS MCP request, or None.

    The Starlette middleware stashes it on ``request.state.username`` after
    resolving the caller's per-user token. Starlette backs ``request.state``
    with the shared ASGI ``scope["state"]`` dict, and the MCP SDK frames every
    inbound message with that very Request (``ServerMessageMetadata.request_context``),
    so tool wrappers read it via the injected tool ``Context`` — even though
    the SDK executes tool handlers in its own session task rather than the
    HTTP request's task (verified end-to-end against mcp 2.3.0).
    """
    try:
        request = ctx.request_context.request
    except ValueError:
        return None  # Context not bound to a request (cannot happen for tools/call)
    if request is None:
        return None
    return getattr(request.state, "username", None)


def _unauthorized_tool_response() -> Dict[str, Any]:
    """Structured 401-flavored output for a request with no username context.

    Unreachable while the middleware guards /mcp; kept fail-closed so a user
    context gap can never silently act on the wrong (or a default) collection.
    """
    return {
        "success": False,
        "error": "Unauthorized: no authenticated user on this request",
        "error_type": "UnauthorizedError",
    }


# --- Pre-login CSRF binding (login-CSRF fix) --------------------------------
#
# POST /login is the one state-changing route OUTSIDE the session-bound CSRF
# sweep (verify_csrf needs a session, which a pre-login visitor has none of),
# so it carries its own binding: GET /login mints a random nonce plus an HMAC
# over it and hands BOTH to the browser — the nonce|MAC value as a short-lived
# cookie scoped to /login and, embedded in the form, the same value as a
# hidden field. POST /login must return the identical value via cookie AND
# field, and the MAC must verify under a key derived from SESSION_SECRET under
# the ``anki-mcp/prelogin/v1`` domain label. A cross-site page can neither
# read the cookie (SameSite=strict, HttpOnly) nor know the field value, so a
# forged login POST fails closed. Deliberately NOT an Origin/Referer
# comparison: that breaks behind TLS-terminating proxies and is unnecessary
# here — the bearer token the attacker cannot obtain is the cookie itself.
#
# Kept in main.py (not webauth.py) as a self-contained app-layer concern; the
# helpers mirror webauth's pure-function style so they unit test the same way.
PRELOGIN_COOKIE_NAME = "anki_prelogin"
PRELOGIN_FIELD_NAME = "prelogin_token"
PRELOGIN_KEY_DOMAIN = b"anki-mcp/prelogin/v1"
PRELOGIN_TTL_SECONDS = 600  # long enough to read the form, short by design
PRELOGIN_NONCE_BYTES = 32

# Cap on form POST bodies for the web routes: read from the declared
# Content-Length BEFORE starlette spools any body bytes into memory/disk.
MAX_FORM_BODY_BYTES = 64 * 1024

# Transport-level concurrency cap handed to uvicorn (bounds half-open
# connections plus in-flight requests per worker; uvicorn's default is None).
UVICORN_LIMIT_CONCURRENCY = 32

# Dedicated cap on pre-auth password verification: unauthenticated callers
# cannot occupy more than this many of the shared worker tokens with scrypt
# burns, whatever uvicorn's overall ceiling is (audit remediation half 2).
login_verify_capacity = anyio.CapacityLimiter(4)


def _prelogin_key(session_secret: str) -> bytes:
    """Derive the prelogin-binding key, domain-separated from every other use of the secret."""
    return hmac.new(session_secret.encode("utf-8"), PRELOGIN_KEY_DOMAIN, hashlib.sha256).digest()


def _issue_prelogin(session_secret: str, ttl_seconds: int = PRELOGIN_TTL_SECONDS) -> str:
    """Mint a ``nonce|expiry|HMAC(nonce|expiry)`` pre-login CSRF token (#30)."""
    nonce = secrets.token_urlsafe(PRELOGIN_NONCE_BYTES)
    expiry = str(int(time.time()) + int(ttl_seconds))
    payload = f"{nonce}|{expiry}"
    mac = hmac.new(_prelogin_key(session_secret), payload.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{payload}|{mac}"


def _verify_prelogin(session_secret: str, value: str) -> bool:
    """Check a pre-login token's MAC and embedded expiry; malformed/expired returns False."""
    if not session_secret or not isinstance(value, str):
        return False
    parts = value.split("|")
    if len(parts) != 3:
        return False
    nonce, expiry_str, mac = parts
    if not nonce or not expiry_str or not mac or len(nonce) > 256 or len(mac) != 64:
        return False
    try:
        expected = hmac.new(
            _prelogin_key(session_secret),
            f"{nonce}|{expiry_str}".encode("ascii"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(expected.encode("ascii"), mac.encode("ascii")):
            return False
        expiry = int(expiry_str)
    except (UnicodeEncodeError, TypeError, ValueError):
        return False
    return time.time() < expiry


def _body_too_large(request: Request, max_bytes: int = MAX_FORM_BODY_BYTES) -> bool:
    """True when the request body must be refused before parsing.

    Reads headers only and touches no body bytes, so an oversized form POST is
    refused before starlette's form parser allocates for it (the parser caps
    are per-field, not per-body, and file parts spool to disk unchecked).
    A chunked body (no Content-Length) is refused outright: browsers never
    chunk form posts, and starlette's per-field caps do not bound multipart
    file parts, so admitting chunked would reopen the pre-auth spool path.
    Audit F-05: a declared Content-Length that fails int() parsing or is
    negative is also refused — int("-1") used to slip under the cap. A
    missing Content-Length passes here only because _enforce_body_limit
    bounds the bytes it actually streams.
    """
    if request.headers.get("transfer-encoding"):
        return True
    raw = request.headers.get("content-length", "")
    try:
        val = int(raw)
    except ValueError:
        # Unparseable/absent without transfer-encoding: a *present* garbage
        # length is refused fail-closed; absent is left to the streaming cap.
        return raw != ""
    return val < 0 or val > max_bytes


async def _enforce_body_limit(
    request: Request, max_bytes: int = MAX_FORM_BODY_BYTES
) -> bool:
    """True when the body fits ``max_bytes``; False when it must be refused.

    Header check first, then the body itself is streamed chunk by chunk and
    cut off the moment the accumulated size exceeds the cap — audit F-05: a
    declared Content-Length is a claim (absent over HTTP/2 or a chunked hop),
    not a bound. On success the bytes are cached as ``request._body`` so the
    subsequent form()/json() parse reads this bounded in-memory buffer
    instead of re-reading the socket.
    """
    if _body_too_large(request, max_bytes):
        return False
    buf = bytearray()
    async for chunk in request.stream():
        buf.extend(chunk)
        if len(buf) > max_bytes:
            return False
    request._body = bytes(buf)
    return True


async def _read_bounded_form(
    request: Request, max_bytes: int = MAX_FORM_BODY_BYTES
) -> Tuple[Optional[FormData], Optional[Response]]:
    """Parse the form under the streaming body cap with file parts banned.

    Returns ``(form, None)`` on success, or ``(None, response)`` where the
    response is a clean 413 (body over the cap, declared or while streaming)
    or a 400 (form body starlette's parser rejects). ``max_files=0`` refuses
    every multipart file part at part-begin — before starlette spools
    anything to /tmp — and ``max_fields=20`` bounds the per-request field
    count (audit F-05).
    """
    if not await _enforce_body_limit(request, max_bytes):
        return None, HTMLResponse(_message_page("Request body too large."), status_code=413)
    try:
        form = await request.form(max_files=0, max_fields=20)
    except (MultiPartException, ValueError):
        return None, HTMLResponse(_message_page("Malformed form body."), status_code=400)
    return form, None


def _uvicorn_run_kwargs(settings: Settings) -> Dict[str, Any]:
    """Keyword arguments for uvicorn.run in main(), testable without a server.

    Keeping this in one place lets tests pin the availability-relevant kwargs
    (limit_concurrency) by source inspection instead of booting uvicorn. The
    concurrency ceiling stays above twice the MCP session cap because every
    stateful MCP session holds a stream that also counts toward it.
    proxy_headers/forwarded_allow_ips make request.client.host resolve to the
    X-Forwarded-For value from TRUSTED proxies only (FORWARDED_ALLOW_IPS), so
    the login rate limiter keys on the real client IP instead of merging
    every caller behind a tunnel/reverse proxy into one bucket.
    """
    return {
        "host": settings.mcp_host,
        "port": settings.mcp_port,
        "log_level": settings.log_level.lower(),
        "log_config": None,
        "access_log": False,
        "limit_concurrency": max(UVICORN_LIMIT_CONCURRENCY, 2 * settings.mcp_max_sessions),
        "proxy_headers": True,
        "forwarded_allow_ips": settings.forwarded_allow_ips,
    }


_STATIC_DIR = Path(__file__).resolve().parent / "static"
_APP_CSS_BYTES = (_STATIC_DIR / "app.css").read_bytes()
_APP_JS_BYTES = (_STATIC_DIR / "app.js").read_bytes()

# Retained as empty constants only in case external callers inspect attributes.
_PAGE_CSS = ""
_APP_CSS = ""

_CONFIRM_DIALOG_HTML = """<dialog id="confirm-dialog" closedby="any" aria-labelledby="confirm-dialog-title" aria-describedby="confirm-dialog-message">
  <h2 id="confirm-dialog-title">Confirm action</h2>
  <p id="confirm-dialog-message"></p>
  <div class="btn-row">
    <button type="button" id="confirm-dialog-cancel">Cancel</button>
    <button type="button" id="confirm-dialog-ok" class="danger">Confirm</button>
  </div>
</dialog>"""


def _page(
    title: str,
    body: str,
    css: str = _PAGE_CSS,
    main_class: str = "",
    header_html: str = "",
) -> str:
    body_class = ' class="centered-page"' if not main_class else ""
    main_cls = main_class or "auth-card"
    dialog_html = _CONFIRM_DIALOG_HTML if main_class == "app" else ""
    outer_header = f"{header_html}\n" if header_html else ""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>{html.escape(title)}</title>
<link rel="stylesheet" href="/static/app.css">
<script src="/static/app.js" defer></script>
</head>
<body{body_class}>
{outer_header}<main class="{html.escape(main_cls)}">
{body}
</main>
{dialog_html}
</body>
</html>"""


def _safe_next(candidate: object) -> Optional[str]:
    """A validated same-origin return path for post-login redirects, or None.

    Only site-absolute paths qualify ("/…", never "//…" or scheme-ful URLs),
    so a `next` parameter can never turn /login into an open redirector. Used
    by the OAuth authorize flow to send a freshly signed-in user back to the
    consent screen instead of stranding them on the portal home.
    """
    if not isinstance(candidate, str) or not candidate.startswith("/"):
        return None
    if candidate.startswith("//") or len(candidate) > 512 or "\\" in candidate:
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in candidate):
        return None
    return candidate


def _login_page(
    error: Optional[str] = None, prelogin_token: str = "", next_path: Optional[str] = None
) -> str:
    error_html = f'<p class="error">{html.escape(error)}</p>' if error else ""
    next_input = (
        f'\n  <input type="hidden" name="next" value="{html.escape(next_path)}">' if next_path else ""
    )
    return _page(
        "Anki MCP - Sign in",
        f"""<h1>Sign in</h1>
<form method="post" action="/login">
  <input type="hidden" name="{PRELOGIN_FIELD_NAME}" value="{html.escape(prelogin_token)}">{next_input}
  <label for="username">Username</label>
  <input id="username" name="username" autocomplete="username" autofocus required>
  <label for="password">Password</label>
  <input id="password" name="password" type="password" autocomplete="current-password" required>
  <button type="submit" class="primary">Sign in</button>
</form>
{error_html}""",
    )


def _message_page(
    message: str, back_href: str = "/login", back_label: str = "Back to sign in"
) -> str:
    return _page(
        "Anki MCP",
        f'<p>{html.escape(message)}</p>\n<p><a href="{html.escape(back_href)}">{html.escape(back_label)}</a></p>',
    )


def _forbidden_page() -> str:
    return _page(
        "Anki MCP - Forbidden",
        '<p class="error">Admin access required.</p>'
        '<p><a href="/">Back to your portal</a></p>',
    )


def _mask_token(raw_token: Optional[str]) -> str:
    """Masked token display: first 4 + last 4 chars of the RAW token (``aB3d…9zQ``)."""
    if not raw_token:
        return ""
    if len(raw_token) < 8:
        return "…"
    return f"{raw_token[:4]}…{raw_token[-4:]}"


def _mask_email(email: str) -> str:
    """Masked AnkiWeb email: ``user@example.com`` -> ``u***@example.com``.

    The password is never displayed anywhere.
    """
    local, sep, domain = (email or "").partition("@")
    if not sep:
        return ""
    return f"{local[:1]}***@{domain}"


def _app_header(user: User, csrf_token: str, *, active_path: str = "") -> str:
    """Shared portal/admin header: brand, identity, portal/admin links, logout."""
    def _nav_link(href: str, label: str) -> str:
        current = ' aria-current="page"' if active_path == href else ""
        return f'<a href="{href}"{current}>{label}</a>'

    admin_link = _nav_link("/admin", "Admin") if user.role == "admin" else ""
    return f"""<header class="top">
  <span class="brand">Anki MCP</span>
  <nav aria-label="Primary">
    <span>Logged in as <strong>{html.escape(user.username)}</strong></span>
    {_nav_link("/", "Portal")}
    {_nav_link("/portal/tools", "Tools")}
    {admin_link}
    <form method="post" action="/logout">
      <input type="hidden" name="csrf_token" value="{html.escape(csrf_token)}">
      <button type="submit">Log out</button>
    </form>
  </nav>
</header>"""


def _flash_html(flash: Optional[Tuple[str, str]]) -> str:
    """Render a consumed flash message; ``token`` kind gets the one-time reveal."""
    if flash is None:
        return ""
    kind, message = flash
    if kind == "token":
        target_user = ""
        token_value = message
        if "\n" in message:
            target_user, token_value = message.split("\n", 1)
        user_note = f" for <strong>{html.escape(target_user)}</strong>" if target_user else ""
        return (
            f'<div class="flash token" role="status"><strong>'
            f"Copy this now{user_note} &mdash; it will not be shown again.</strong>"
            f'<pre id="flash-token">{html.escape(token_value)}</pre>'
            '<div class="btn-row">'
            '<button type="button" class="small" data-copy-target="flash-token" '
            'data-copy-status="flash-copy-status">Copy to clipboard</button>'
            '<span id="flash-copy-status" class="copy-feedback" role="status" aria-live="polite"></span>'
            "</div></div>"
        )
    css_class = "flash" if kind == "info" else f"flash {kind}"
    role = "alert" if kind == "error" else "status"
    return f'<div class="{css_class}" role="{role}">{html.escape(message)}</div>'


def _collect_deck_stats(col) -> Dict[str, Any]:
    """Deck stats for the portal table; runs inside registry.run on a worker thread.

    Deliberately cheap and reliable: ONE grouped query over the cards table for
    per-deck note/card/due counts, plus the scheduler's overall due counts.
    Due semantics per card queue: 1 (learning) stores an epoch-seconds
    timestamp; 2 (review) and 3 (day-learn) store a day ordinal — each compared
    against the scheduler's own clock.
    """
    now_ts = int(time.time())
    today = col.sched.today
    rows = col.db.all(
        "SELECT did, COUNT(DISTINCT nid), COUNT(), "
        "SUM(CASE WHEN queue = 1 AND due <= ? THEN 1 "
        "WHEN queue IN (2, 3) AND due <= ? THEN 1 ELSE 0 END) "
        "FROM cards GROUP BY did",
        now_ts,
        today,
    )
    counts_by_did = {row[0]: row for row in rows}
    decks = [
        {
            "name": deck.name,
            "notes": counts_by_did.get(deck.id, (0, 0, 0, 0))[1],
            "cards": counts_by_did.get(deck.id, (0, 0, 0, 0))[2],
            "due": counts_by_did.get(deck.id, (0, 0, 0, 0))[3],
        }
        for deck in sorted(col.decks.all_names_and_ids(), key=lambda d: d.name.lower())
    ]
    new_count, learn_count, review_count = col.sched.counts()
    return {
        "decks": decks,
        "due": {"new": int(new_count), "learn": int(learn_count), "review": int(review_count)},
    }


def _deck_tree(decks: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Nest the flat deck list into a tree keyed by the ``::`` path separator.

    Each node carries the LAST path segment as its label plus own counts
    (what the deck itself holds) and subtree counts, which start as the own
    values and gain every descendant's on the way up in :func:`_aggregate_deck`.
    Sibling order follows the input order (``_collect_deck_stats`` already
    sorts case-insensitively by full name). A parent path that arrives without
    its own entry (cannot happen in Anki, which materialises parents) still
    gets a placeholder node so the nesting stays well-formed.
    """
    roots: List[Dict[str, Any]] = []
    index: Dict[str, Dict[str, Any]] = {}
    for deck in decks:
        parts = str(deck["name"]).split("::")
        parent: Optional[Dict[str, Any]] = None
        for depth, label in enumerate(parts):
            path = "::".join(parts[: depth + 1])
            node = index.get(path)
            if node is None:
                node = {
                    "label": label,
                    "children": [],
                    "own_notes": 0,
                    "own_cards": 0,
                    "own_due": 0,
                    "notes": 0,
                    "cards": 0,
                    "due": 0,
                }
                index[path] = node
                (roots if parent is None else parent["children"]).append(node)
            parent = node
        assert parent is not None
        parent["own_notes"] += int(deck["notes"])
        parent["own_cards"] += int(deck["cards"])
        parent["own_due"] += int(deck["due"])
        parent["notes"] += int(deck["notes"])
        parent["cards"] += int(deck["cards"])
        parent["due"] += int(deck["due"])
    return roots


def _aggregate_deck(node: Dict[str, Any]) -> None:
    """Fold each child's subtree counts into ``node`` (in place, recursive)."""
    for child in node["children"]:
        _aggregate_deck(child)
        node["notes"] += child["notes"]
        node["cards"] += child["cards"]
        node["due"] += child["due"]


def _deck_node_html(node: Dict[str, Any]) -> str:
    """One <details class="decknode"> row: last-segment name, subtree counts.

    Numbers on a parent are SUBTREE aggregates (own + all descendants); when
    the parent itself directly holds cards a muted ``(own ...)`` hint shows
    its own numbers so the aggregate cannot be misread. Child nodes are
    nested inside the parent's <details>, which also indents them via CSS.
    """
    counts = (
        f'<span class="counts">{node["notes"]} notes &middot; {node["cards"]} cards '
        f'&middot; {node["due"]} due</span>'
    )
    own = ""
    if node["children"] and (node["own_notes"] or node["own_cards"] or node["own_due"]):
        own = (
            f'<span class="muted">(own {node["own_notes"]} notes, '
            f'{node["own_cards"]} cards, {node["own_due"]} due)</span>'
        )
    children_html = "".join(_deck_node_html(child) for child in node["children"])
    leaf_class = " leaf" if not node["children"] else ""
    return (
        f'<details class="decknode{leaf_class}">'
        f'<summary><span class="deckname">{html.escape(node["label"])}</span>{counts}{own}</summary>'
        f"{children_html}</details>"
    )


def _deck_section(stats: Optional[Dict[str, Any]]) -> str:
    if stats is None:
        return (
            '<section><h2>Decks</h2>'
            '<p class="muted">Deck statistics are unavailable right now.</p></section>'
        )
    roots = _deck_tree(stats["decks"])
    for root in roots:
        _aggregate_deck(root)
    tree = "".join(_deck_node_html(root) for root in roots)
    toolbar = ""
    if tree:
        toolbar = (
            '<div class="deck-toolbar">'
            '<input id="deck-filter" type="search" placeholder="Filter decks..." aria-label="Filter decks">'
            '<button type="button" id="deck-expand-all" class="small">Expand all</button>'
            '<button type="button" id="deck-collapse-all" class="small">Collapse all</button>'
            "</div>"
        )
    else:
        tree = '<p class="muted">No decks yet.</p>'
    due = stats["due"]
    empty_filter = '<p id="deck-filter-empty" class="muted hidden">No matching decks.</p>' if toolbar else ""
    return f"""<section>
  <h2>Decks</h2>
  {toolbar}
  {tree}
  {empty_filter}
  <p class="muted">Due now: {due['new']} new, {due['learn']} learning, {due['review']} review.</p>
</section>"""


def _human_size(num_bytes: int) -> str:
    """Human-readable byte size ("1.2 MB"); anything below 1 KB stays exact."""
    size = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024.0 or unit == "TB":
            return f"{int(size)} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024.0
    return f"{size:.1f} TB"


def _backup_section(
    csrf_token: str, backups: Optional[List[Dict[str, Any]]], show_all: bool = False
) -> str:
    """Version history: newest snapshots (When (UTC) / Reason / Size) + row actions.

    ``backups`` is a ``registry.list_backups`` record list (newest first) or
    None when the listing failed — a listing failure must not take the portal
    down, mirroring the deck-stats posture. By default at most BACKUP_LIST_LIMIT
    rows render with a "+N older · Show all" control; ``show_all=True`` lists
    every snapshot.
    """
    if backups is None:
        listing = '<p class="muted">Snapshot list is unavailable right now.</p>'
    elif not backups:
        listing = (
            '<p class="muted">No snapshots yet &mdash; one is created before '
            "every sync and destructive change.</p>"
        )
    else:
        visible = backups if show_all else backups[:BACKUP_LIST_LIMIT]
        rows = "".join(
            f"<tr><td>{html.escape(str(entry['timestamp']))}</td>"
            f"<td><code>{html.escape(str(entry['reason']))}</code></td>"
            f"<td>{_human_size(int(entry['size_bytes']))}</td>"
            '<td><a href="/portal/backup/confirm?file='
            f'{html.escape(quote(str(entry["filename"]), safe=""))}">Restore</a> &middot; '
            '<a href="/portal/backup/download?file='
            f'{html.escape(quote(str(entry["filename"]), safe=""))}">Download</a></td></tr>'
            for entry in visible
        )
        older = len(backups) - len(visible)
        if show_all and len(backups) > BACKUP_LIST_LIMIT:
            older_note = (
                f'<p class="muted">Showing all {len(backups)} snapshots &middot; '
                f'<a href="/">Show recent {BACKUP_LIST_LIMIT}</a></p>'
            )
        elif older > 0:
            older_note = (
                f'<p class="muted">+{older} older &middot; '
                '<a href="/?backups=all">Show all</a></p>'
            )
        else:
            older_note = ""
        listing = (
            f"""<div class="tablewrap"><table>
      <thead><tr><th>When (UTC)</th><th>Reason</th><th>Size</th><th>Actions</th></tr></thead>
      <tbody>{rows}</tbody>
    </table></div>
    {older_note}"""
        )
    return f"""<section>
  <h2>Version history</h2>
  <p>A snapshot is taken before every sync and destructive change. Restoring
  replaces the current collection &mdash; the replaced state is kept
  automatically as a pre-restore snapshot. Snapshots exclude media files.</p>
  <form method="post" action="/portal/backup/create" data-pending-label="Backing up...">
    <input type="hidden" name="csrf_token" value="{html.escape(csrf_token)}">
    <button type="submit">Back up now</button>
  </form>
  {listing}
</section>"""


def _backup_confirm_page(user: User, csrf_token: str, entry: Dict[str, Any]) -> str:
    """Small confirm page for restoring one validated snapshot.

    Shows the snapshot's timestamp/reason/size, warns that restoring replaces
    the current collection (the pre-restore snapshot keeps the replaced
    state), and carries the CSRF'd POST form with the filename hidden field.
    """
    filename = str(entry["filename"])
    return _page(
        "Anki MCP - Restore snapshot",
        f"""<section>
  <h1>Restore snapshot</h1>
  <p>You are about to restore <code>{html.escape(filename)}</code></p>
  <div class="tablewrap"><table>
    <thead><tr><th>When</th><th>Reason</th><th>Size</th></tr></thead>
    <tbody><tr>
      <td>{html.escape(str(entry["timestamp"]))}</td>
      <td><code>{html.escape(str(entry["reason"]))}</code></td>
      <td>{_human_size(int(entry["size_bytes"]))}</td>
    </tr></tbody>
  </table></div>
  <p class="error">Restoring replaces the CURRENT collection with this snapshot.
  The collection as it is now is kept automatically as a pre-restore snapshot,
  so this restore is itself reversible.</p>
  <p>After restoring, the next AnkiWeb sync reconciles the differences with
  AnkiWeb &mdash; review the changes before syncing.</p>
  <form method="post" action="/portal/backup/restore" data-pending-label="Restoring...">
    <input type="hidden" name="csrf_token" value="{html.escape(csrf_token)}">
    <input type="hidden" name="file" value="{html.escape(filename)}">
    <button type="submit" class="danger">Restore this snapshot</button>
  </form>
  <p><a href="/">Back to portal</a></p>
</section>""",
        css=_APP_CSS,
        main_class="app",
        header_html=_app_header(user, csrf_token),
    )


def _portal_page(
    user: User,
    csrf_token: str,
    flash: Optional[Tuple[str, str]],
    stats: Optional[Dict[str, Any]],
    backups: Optional[List[Dict[str, Any]]],
    token_mask: str,
    *,
    grants: Optional[List[Dict[str, Any]]] = None,
    show_all_backups: bool = False,
    mcp_path: str = "/mcp",
) -> str:
    if token_mask:
        token_state = (
            "<p>Current token (masked preview only &mdash; the portal never shows "
            f"the full value): <code>{html.escape(token_mask)}</code></p>"
        )
    else:
        # Legacy record without token_plaintext: the raw value was never stored.
        token_state = '<p class="muted">Token not viewable &mdash; regenerate to view.</p>'
    credentials_state = (
        f"<p>Saved for <code>{html.escape(_mask_email(user.ankiweb_email))}</code>.</p>"
        if user.ankiweb_email
        else '<p class="muted">Not set.</p>'
    )
    disconnect_controls = ""
    if user.ankiweb_email:
        disconnect_controls = f"""
  <div class="btn-row">
    <form method="post" action="/portal/credentials/test" data-pending-label="Testing...">
      <input type="hidden" name="csrf_token" value="{html.escape(csrf_token)}">
      <button type="submit">Test connection</button>
    </form>
    <form method="post" action="/portal/credentials/disconnect"
          data-confirm-title="Disconnect AnkiWeb"
          data-confirm-message="Remove saved AnkiWeb credentials for this account? Automatic syncs will stop until you sign in again."
          data-confirm-cta="Disconnect">
      <input type="hidden" name="csrf_token" value="{html.escape(csrf_token)}">
      <button type="submit" class="danger">Disconnect</button>
    </form>
  </div>"""

    grants_list = grants or []
    if grants_list:
        grant_rows = "".join(
            f"<tr><td>{html.escape(str(g['client_name']))}</td>"
            f"<td>{html.escape(time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(float(g['created_at'] or 0.0))) if g.get('created_at') else '—')}</td>"
            f"""<td><form method="post" action="/portal/oauth/revoke"
                  data-confirm-title="Revoke OAuth app"
                  data-confirm-message="Disconnect this OAuth app? Its active and refresh tokens will stop working immediately."
                  data-confirm-cta="Revoke">
              <input type="hidden" name="csrf_token" value="{html.escape(csrf_token)}">
              <input type="hidden" name="grant_id" value="{html.escape(str(g['grant_id']))}">
              <button type="submit" class="danger small">Revoke</button>
            </form></td></tr>"""
            for g in grants_list
        )
        oauth_body = (
            '<div class="tablewrap"><table>'
            "<thead><tr><th>App</th><th>Authorized (UTC)</th><th>Action</th></tr></thead>"
            f"<tbody>{grant_rows}</tbody></table></div>"
        )
    else:
        oauth_body = '<p class="muted">No connected OAuth apps yet. Connectors like Claude Desktop or claude.ai appear here after consent.</p>'

    escaped_path = html.escape(mcp_path)
    config_template = (
        '{\n'
        '  "mcpServers": {\n'
        '    "anki": {\n'
        f'      "url": "__ORIGIN__{escaped_path}",\n'
        '      "headers": {\n'
        '        "Authorization": "Bearer YOUR_MCP_TOKEN"\n'
        '      }\n'
        '    }\n'
        '  }\n'
        '}'
    )

    body = f"""<h1>Account portal</h1>
{_flash_html(flash)}
<section>
  <h2>MCP token</h2>
  <p>Authenticate MCP clients with this account's Bearer token. The full token is
  shown exactly once &mdash; when the account is created or when you press
  <strong>Regenerate token</strong> &mdash; so copy it immediately; it is never
  displayed again afterwards.</p>
  {token_state}
  <form method="post" action="/portal/regenerate-token"
        data-confirm-title="Regenerate MCP token"
        data-confirm-message="Your previous static Bearer token, active /mcp sessions, and connected OAuth apps will stop working immediately (OAuth apps will need to reconnect)."
        data-confirm-cta="Regenerate token">
    <input type="hidden" name="csrf_token" value="{html.escape(csrf_token)}">
    <button type="submit">Regenerate token</button>
  </form>
</section>
<section>
  <h2>MCP client setup</h2>
  <p>Point OAuth-compatible connectors (Claude Desktop, claude.ai) at your MCP URL, or pass your Bearer token in <code>Authorization</code> for Cursor/CLI clients.</p>
  <p>Endpoint: <code id="mcp-endpoint" data-origin-template="__ORIGIN__{escaped_path}">{escaped_path}</code>
    <button type="button" class="small" data-copy-target="mcp-endpoint" data-copy-status="mcp-url-status">Copy URL</button>
    <span id="mcp-url-status" class="copy-feedback" role="status" aria-live="polite"></span>
  </p>
  <pre id="mcp-config-snippet" class="snippet" data-origin-template="{html.escape(config_template, quote=True)}">{html.escape(config_template.replace('__ORIGIN__', ''))}</pre>
  <div class="btn-row">
    <button type="button" class="small" data-copy-target="mcp-config-snippet" data-copy-status="mcp-cfg-status">Copy JSON config</button>
    <span id="mcp-cfg-status" class="copy-feedback" role="status" aria-live="polite"></span>
  </div>
</section>
{_deck_section(stats)}
{_backup_section(csrf_token, backups, show_all=show_all_backups)}
<section>
  <h2>AnkiWeb credentials</h2>
  <p>Needed to synchronize with AnkiWeb. Credentials are encrypted at rest when
  a deployment secret is configured and never displayed.</p>
  {credentials_state}
  <form method="post" action="/portal/credentials">
    <input type="hidden" name="csrf_token" value="{html.escape(csrf_token)}">
    <label for="ankiweb-email">AnkiWeb email</label>
    <input id="ankiweb-email" name="email" type="email" autocomplete="off" required>
    <label for="ankiweb-password">AnkiWeb password</label>
    <input id="ankiweb-password" name="password" type="password" autocomplete="new-password" required>
    <div class="btn-row">
      <button type="submit" class="primary">Save credentials</button>
    </div>
  </form>
  {disconnect_controls}
</section>
<section>
  <h2>Connected OAuth apps</h2>
  <p>Revoking an app invalidates its OAuth access and refresh tokens immediately without rotating your personal MCP token.</p>
  {oauth_body}
</section>
<section>
  <h2>Account password</h2>
  <p>Change your web portal sign-in password (minimum {MIN_PASSWORD_LENGTH} characters). Active sessions in other browsers will be signed out.</p>
  <form method="post" action="/portal/password">
    <input type="hidden" name="csrf_token" value="{html.escape(csrf_token)}">
    <label for="pw-current">Current password</label>
    <input id="pw-current" name="current_password" type="password" autocomplete="current-password" required>
    <label for="pw-new">New password</label>
    <input id="pw-new" name="new_password" type="password" autocomplete="new-password" minlength="{MIN_PASSWORD_LENGTH}" required>
    <label for="pw-confirm">Confirm new password</label>
    <input id="pw-confirm" name="confirm_password" type="password" autocomplete="new-password" minlength="{MIN_PASSWORD_LENGTH}" required>
    <div class="btn-row">
      <button type="submit">Update password</button>
    </div>
  </form>
</section>
<section>
  <h2>Synchronize</h2>
  <p>Backs up this account's collection locally, then syncs it with AnkiWeb.</p>
  <form method="post" action="/portal/sync" data-pending-label="Syncing...">
    <input type="hidden" name="csrf_token" value="{html.escape(csrf_token)}">
    <button type="submit" class="primary">Sync now</button>
  </form>
</section>"""
    return _page("Anki MCP - Portal", body, css=_APP_CSS, main_class="app", header_html=_app_header(user, csrf_token, active_path="/"))


def _sync_result_page(
    result: Dict[str, Any], csrf_token: str, user: Optional[User] = None
) -> str:
    """Render the sync_user result dict on a dedicated page."""
    header = _app_header(user, csrf_token) if user is not None else ""
    if result.get("success"):
        detail = (
            '<p class="ok">Sync succeeded.</p>'
            f'<pre class="syncout">{html.escape(str(result.get("output", "")))}</pre>'
        )
    else:
        unknown_note = (
            " The transfer may or may not have been applied &mdash; check AnkiWeb before retrying."
            if result.get("outcome_unknown")
            else ""
        )
        detail = (
            f'<p class="error">Sync failed ({html.escape(str(result.get("error_type", "Error")))}): '
            f'{html.escape(str(result.get("error", "unknown error")))}.{unknown_note}</p>'
        )
        if result.get("full_sync_required"):
            token = html.escape(csrf_token)
            detail += f"""
<section>
  <h2>Choose full-sync direction</h2>
  <p>AnkiWeb requires a full sync with a direction only you can choose.
  A snapshot of this service's collection was already taken; the losing
  side is overwritten wholesale, so pick deliberately.</p>
  <form method="post" action="/portal/sync" data-pending-label="Uploading..." data-confirm-message="Upload will overwrite AnkiWeb's collection with this service's copy. Continue?">
    <input type="hidden" name="csrf_token" value="{token}">
    <input type="hidden" name="full_sync_direction" value="upload">
    <button type="submit" class="danger">Upload &mdash; overwrite AnkiWeb with this service's collection</button>
  </form>
  <form method="post" action="/portal/sync" data-pending-label="Downloading..." data-confirm-message="Download will overwrite this service's collection with AnkiWeb's copy. Continue?">
    <input type="hidden" name="csrf_token" value="{token}">
    <input type="hidden" name="full_sync_direction" value="download">
    <button type="submit" class="danger">Download &mdash; overwrite this service's collection with AnkiWeb's</button>
  </form>
</section>"""
    return _page(
        "Anki MCP - Sync result",
        f"<section><h1>Sync result</h1>\n{detail}\n<p><a href=\"/\">Back to portal</a></p></section>",
        css=_APP_CSS,
        main_class="app",
        header_html=header,
    )


def _admin_page(
    user: User,
    csrf_token: str,
    flash: Optional[Tuple[str, str]],
    accounts: List[User],
    global_patterns: Optional[List[str]] = None,
    *,
    maintenance_mode: bool = False,
    active_sessions: int = 0,
    policy_corrupt: bool = False,
) -> str:
    """Admin console: service status, create-user form, users table, and global tool rules."""
    global_patterns = global_patterns if global_patterns is not None else []
    hidden = (
        f'<input type="hidden" name="csrf_token" value="{html.escape(csrf_token)}">'
        '<input type="hidden" name="username" value="{name}">'
    )
    rows: List[str] = []
    for account in sorted(accounts, key=lambda a: a.username):
        name = html.escape(account.username)
        created = (
            time.strftime("%Y-%m-%d", time.gmtime(account.created_at))
            if account.created_at > 0
            else "&mdash;"
        )
        creds = (
            f"set ({html.escape(_mask_email(account.ankiweb_email))})"
            if account.ankiweb_email
            else "not set"
        )
        role_options = "".join(
            f'<option value="{role}"{" selected" if role == account.role else ""}>{role}</option>'
            for role in ("user", "admin")
        )
        forms = {
            "set-role": f"""<form method="post" action="/admin/set-role">{hidden.format(name=name)}
      <select name="role" aria-label="New role for {name}">{role_options}</select>
      <button type="submit" class="small">Set role</button>
    </form>""",
            "reset-password": f"""<form method="post" action="/admin/reset-password">{hidden.format(name=name)}
      <input name="new_password" type="password" minlength="{MIN_PASSWORD_LENGTH}" placeholder="new password (min {MIN_PASSWORD_LENGTH})" required aria-label="New password for {name}">
      <button type="submit" class="small">Reset password</button>
    </form>""",
            "regenerate-token": f"""<form method="post" action="/admin/regenerate-token"
                  data-confirm-title="Regenerate token"
                  data-confirm-message="Invalidate {name}'s existing MCP token and close its active MCP sessions?"
                  data-confirm-cta="Regenerate token">{hidden.format(name=name)}
      <button type="submit" class="small">Regenerate token</button>
    </form>""",
            "delete-user": f"""<form method="post" action="/admin/delete-user"
                  data-confirm-title="Delete user account"
                  data-confirm-message="Archive {name}'s data directory under deleted/ and remove the account?"
                  data-confirm-cta="Delete user">{hidden.format(name=name)}
      <input name="confirm_username" placeholder="type username to confirm" required aria-label="Confirm delete of {name}">
      <button type="submit" class="danger small">Delete</button>
    </form>""",
        }
        rows.append(
            f"""<tr>
  <td>{name}</td>
  <td>{html.escape(account.role)}</td>
  <td>{created}</td>
  <td>{creds}</td>
  <td>{"yes" if account.token_hash else "no"}</td>
  <td>{forms['set-role']}{forms['reset-password']}{forms['regenerate-token']}{forms['delete-user']}</td>
</tr>"""
        )
    maint_chip = (
        '<span class="chip off-global">paused (maintenance on)</span>'
        if maintenance_mode
        else '<span class="chip on">active (normal)</span>'
    )
    next_maint = "false" if maintenance_mode else "true"
    maint_cta = "Disable maintenance mode" if maintenance_mode else "Enable maintenance mode"
    maint_confirm = (
        ""
        if maintenance_mode
        else ' data-confirm-title="Enable maintenance mode"'
        ' data-confirm-message="Pause all MCP writes and AnkiWeb syncs for every user until disabled?"'
        ' data-confirm-cta="Enable maintenance mode"'
    )
    policy_banner = (
        '<div class="flash error" role="alert"><strong>Global tool_policy.json is corrupt or unreadable</strong> '
        "&mdash; failing closed (all MCP tools are currently denied). Review and click "
        "<strong>Save global rules</strong> below to repair it.</div>"
        if policy_corrupt
        else ""
    )
    body = f"""<h1>Admin console</h1>
{_flash_html(flash)}
{policy_banner}
<section>
  <h2>Service status &amp; maintenance</h2>
  <div class="stat-grid">
    <div class="stat-card"><div class="stat-label">Accounts</div><div class="stat-value">{len(accounts)}</div></div>
    <div class="stat-card"><div class="stat-label">Active /mcp sessions</div><div class="stat-value">{int(active_sessions)}</div></div>
    <div class="stat-card"><div class="stat-label">Writes &amp; syncs</div><div class="stat-value">{maint_chip}</div></div>
  </div>
  <form method="post" action="/admin/maintenance" class="btn-row"{maint_confirm}>
    <input type="hidden" name="csrf_token" value="{html.escape(csrf_token)}">
    <input type="hidden" name="enabled" value="{next_maint}">
    <button type="submit">{maint_cta}</button>
  </form>
</section>
<section>
  <h2>Create user</h2>
  <form method="post" action="/admin/create-user">
    <input type="hidden" name="csrf_token" value="{html.escape(csrf_token)}">
    <label for="new-username">Username</label>
    <input id="new-username" name="username" required pattern="[a-z0-9_-]{{1,32}}" title="1-32 lowercase letters, digits, underscores, or hyphens">
    <label for="new-password">Password</label>
    <input id="new-password" name="password" type="password" minlength="{MIN_PASSWORD_LENGTH}" required>
    <label for="new-role">Role</label>
    <select id="new-role" name="role"><option value="user">user</option><option value="admin">admin</option></select>
    <div class="btn-row"><button type="submit" class="primary">Create user</button></div>
  </form>
  <p class="muted">The new account's MCP token is shown once after creation &mdash; copy it for the user.</p>
</section>
<section>
  <h2>Users</h2>
  <div class="tablewrap"><table>
    <thead><tr><th>Username</th><th>Role</th><th>Created</th><th>AnkiWeb</th><th>Token</th><th>Actions</th></tr></thead>
    <tbody>{''.join(rows) or '<tr><td colspan="6">No users.</td></tr>'}</tbody>
  </table></div>
  <p class="muted">Deleting a user requires typing their username to confirm; their data
  directory is moved under <code>deleted/</code>, never removed.</p>
</section>
<section>
  <h2>Global tool rules</h2>
  <p class="muted">These disable rules apply to EVERY account (admins included) and cannot be
  overridden: users may add their own rules on their Tools page, but nothing can re-enable a
  tool matched here. Same grammar as user rules &mdash; exact tool name or trailing-* prefix.</p>
  {_tool_rules_form('/admin/tool-rules', csrf_token, global_patterns, 'Save global rules', include_presets=True)}
  {_tool_reference_html(global_patterns, [], interactive=True, is_admin=True)}
</section>"""
    return _page("Anki MCP - Admin", body, css=_APP_CSS, main_class="app", header_html=_app_header(user, csrf_token, active_path="/admin"))


def _tool_rules_form(
    action: str,
    csrf_token: str,
    patterns: List[str],
    button_label: str,
    *,
    include_presets: bool = False,
) -> str:
    """Shared rules editor for the portal (own rules) and admin (global)."""
    presets = ""
    if include_presets:
        presets = (
            '<div class="preset-bar">'
            '<button type="button" class="small" data-rule-preset="destructive">Stage disable destructive</button>'
            '<button type="button" class="small" data-rule-preset="no-sync">Stage disable sync</button>'
            '<button type="button" class="small" data-rule-preset="clear">Clear staged rules</button>'
            "</div>"
        )
    return f"""<form method="post" action="{html.escape(action)}">
  <input type="hidden" name="csrf_token" value="{html.escape(csrf_token)}">
  <label for="patterns">One rule per line &mdash; an exact tool name (sync_collection) or a trailing-* prefix (delete_*)</label>
  {presets}
  <textarea id="patterns" name="patterns" rows="4" spellcheck="false">{html.escape(chr(10).join(patterns))}</textarea>
  <div class="btn-row"><button type="submit" class="primary">{html.escape(button_label)}</button><span id="patterns-dirty" class="unsaved-badge hidden" role="status" aria-live="polite">Unsaved changes</span></div>
</form>"""


def _tool_reference_html(
    global_patterns: List[str],
    user_patterns: List[str],
    *,
    interactive: bool = False,
    is_admin: bool = False,
) -> str:
    """Grouped per-tool status table (used by both the Tools page and admin)."""
    sections = []
    action_header = "<th>Toggle</th>" if interactive else ""
    for group, names in TOOL_REFERENCE_GROUPS:
        row_parts = []
        for n in names:
            action_cell = ""
            if interactive:
                if not is_admin and matching_rule(n, global_patterns) is not None:
                    action_cell = (
                        '<td><button type="button" class="small" disabled '
                        'title="Disabled globally by admin">Locked</button></td>'
                    )
                else:
                    action_cell = (
                        f'<td><button type="button" class="small" '
                        f'data-tool-toggle="{html.escape(n)}" aria-pressed="false">'
                        "Stage disable</button></td>"
                    )
            row_parts.append(
                f"<tr><td><code>{html.escape(n)}</code></td>"
                f"<td>{_tool_status_chip(n, global_patterns, user_patterns)}</td>"
                f"{action_cell}</tr>"
            )
        rows = "".join(row_parts)
        sections.append(
            f'<h3>{html.escape(group)}</h3>'
            f'<div class="tablewrap"><table><thead><tr><th>Tool</th><th>Status</th>{action_header}</tr></thead>'
            f"<tbody>{rows}</tbody></table></div>"
        )
    return "\n".join(sections)


def _tools_page(
    user: User,
    csrf_token: str,
    flash: Optional[Tuple[str, str]],
    usage: List[Dict[str, Any]],
    global_patterns: List[str],
) -> str:
    """Portal Tools page: recent tool activity, the account's own disable
    rules, and a live status table of every tool. Global (admin) rules are
    shown read-only: they apply to every account and cannot be overridden."""
    activity_rows = []
    for entry in usage:
        outcome = (
            '<span class="ok">ok</span>' if entry.get("ok") else '<span class="error">error</span>'
        )
        error = html.escape(str(entry.get("error") or ""))
        activity_rows.append(
            f"<tr><td>{html.escape(str(entry.get('ts', '')))}</td>"
            f"<td><code>{html.escape(str(entry.get('tool', '')))}</code></td>"
            f"<td>{outcome}</td>"
            f"<td>{html.escape(str(entry.get('duration_ms', 0)))}</td>"
            f"<td>{error}</td></tr>"
        )
    global_note = (
        f"Global rules currently in effect: <code>{html.escape(', '.join(global_patterns))}</code>. "
        "They are set by the server admin and cannot be overridden from this page."
        if global_patterns
        else "No global rules are currently set by the server admin."
    )
    body = f"""<h1>MCP tools</h1>
{_flash_html(flash)}
<section>
  <h2>Tool activity</h2>
  <p class="muted">The most recent MCP tool calls on your account (reads included, refusals too).</p>
  <div class="tablewrap"><table>
    <thead><tr><th>Time (UTC)</th><th>Tool</th><th>Result</th><th>ms</th><th>Error</th></tr></thead>
    <tbody>{''.join(activity_rows) or '<tr><td colspan="5">No tool calls recorded yet.</td></tr>'}</tbody>
  </table></div>
</section>
<section>
  <h2>Your disabled-tool rules</h2>
  <p class="muted">These rules apply only to your account's MCP token and OAuth connections. A matching tool call is refused with an explanatory error. Deny-only: a tool disabled here or by a global rule cannot be re-enabled by another rule.</p>
  {_tool_rules_form('/portal/tools/disabled', csrf_token, user.disabled_tool_patterns, 'Save rules', include_presets=True)}
</section>
<section>
  <h2>All tools</h2>
  <p class="muted">{global_note}</p>
  {_tool_reference_html(global_patterns, user.disabled_tool_patterns, interactive=True)}
</section>"""
    return _page("Anki MCP - Tools", body, css=_APP_CSS, main_class="app", header_html=_app_header(user, csrf_token, active_path="/portal/tools"))


def _deleted_archive_dir(data_dir: str, username: str) -> str:
    """Collision-free archive destination ``<data_dir>/deleted/<name>-<unix_ts>[n]``.

    Deletion never removes files immediately: archived account data is MOVED
    here so it stays recoverable, with owner-only permissions (0o700).
    """
    if not isinstance(username, str) or not USERNAME_RE.fullmatch(username):
        raise ValueError(f"Invalid username {username!r}")
    deleted_root = os.path.join(data_dir, "deleted")
    os.makedirs(deleted_root, mode=0o700, exist_ok=True)
    with suppress(OSError):
        os.chmod(deleted_root, 0o700)
    base = f"{username}-{int(time.time())}"
    dest = os.path.join(deleted_root, base)
    suffix = 1
    while os.path.exists(dest):
        dest = os.path.join(deleted_root, f"{base}-{suffix}")
        suffix += 1
    return dest


def _purge_expired_deleted_archives(data_dir: str, retention_days: int) -> int:
    """Purge ``<data_dir>/deleted/<archive>`` entries older than ``retention_days`` (#25)."""
    if retention_days <= 0:
        return 0
    deleted_root = os.path.join(data_dir, "deleted")
    if not os.path.isdir(deleted_root):
        return 0
    real_root = os.path.realpath(deleted_root)
    cutoff = time.time() - retention_days * 86400
    removed = 0
    try:
        entries = list(os.scandir(deleted_root))
    except OSError:
        return 0
    for entry in entries:
        if entry.is_symlink():
            continue
        candidate = os.path.realpath(entry.path)
        if os.path.dirname(candidate) != real_root:
            continue
        try:
            st = os.lstat(entry.path)
            if st.st_mtime < cutoff and entry.is_dir(follow_symlinks=False):
                shutil.rmtree(entry.path)
                removed += 1
        except OSError as exc:
            logger.warning("Failed to purge expired archive %r: %s", entry.name, exc)
    if removed:
        logger.info("Purged %d expired deleted-user archive(s) older than %d day(s)", removed, retention_days)
    return removed


def _archive_user_data(data_dir: str, username: str) -> Optional[str]:
    """Move ``<data_dir>/users/<name>`` to ``<data_dir>/deleted/<name>-<unix_ts>``.

    The whole directory is MOVED aside so the account's collection stays
    recoverable. The per-user ledger directory is archived separately by
    :func:`_archive_ledger_dir` (it lives outside ``users/`` and must be
    detached before a same-username recreate can reload it).

    Returns the destination path, or None when the user had no data directory.
    Raises ValueError for a non-path-safe username and OSError when the rename
    fails, so callers can abort the account deletion instead of destroying a
    record whose data could not be archived.
    """
    src = os.path.join(data_dir, "users", username)
    if not os.path.isdir(src):
        return None
    dest = _deleted_archive_dir(data_dir, username)
    os.rename(src, dest)
    return dest


def _archive_ledger_dir(data_dir: str, username: str, archive_path: Optional[str]) -> Optional[str]:
    """Move ``<data_dir>/ledgers/<name>`` into the account's deleted/ archive.

    Companion to :func:`_archive_user_data`: the registry's drop_user hook
    clears the IN-MEMORY ledger, but the on-disk ``ledger.json`` would
    otherwise survive deletion and be reloaded — including after a process
    restart — by an account recreated under the same username, replaying the
    previous account's idempotency keys. The directory is renamed to
    ``<archive>/ledgers`` (the same ``deleted/<name>-<ts>`` directory that
    holds the archived collection, or a fresh one when the account had no
    data directory), keeping the whole account recoverable in one place while
    detaching it from the name.

    Returns the destination directory, or None when there was no ledger dir
    (skip silently — nothing to archive). Call AFTER ``drop_user``: once the
    in-memory ledger is popped, no racing sync can recreate the old path
    between the rename and the state drop. Raises on rename failure so the
    caller can log it; by then the record deletion is already committed.
    """
    src = os.path.join(data_dir, "ledgers", username)
    if not os.path.isdir(src):
        return None
    dest_root = archive_path if archive_path else _deleted_archive_dir(data_dir, username)
    os.makedirs(dest_root, exist_ok=True)
    dest = os.path.join(dest_root, "ledgers")
    os.rename(src, dest)
    return dest


MCP_SESSION_ID_HEADER = "mcp-session-id"
MCP_DEFAULT_MAX_SESSIONS_PER_USER = 16


class BoundedSessionManager:
    """Per-user ownership and fairness for the /mcp session table (audit F-04)."""

    def __init__(
        self,
        session_manager: Any,
        user_store: UserStore,
        mcp_path: str,
        max_sessions: int,
        oauth_store: Optional[OAuthStore] = None,
    ):
        self._sdk = session_manager  # SDK StreamableHTTPSessionManager
        self._users = user_store
        self._oauth = oauth_store
        self.mcp_path = mcp_path
        self.max_sessions = max_sessions
        cap = _env_int("MCP_MAX_SESSIONS_PER_USER", MCP_DEFAULT_MAX_SESSIONS_PER_USER)
        self.max_per_user = max(1, min(cap, max_sessions))
        # session_id -> (username, auth_binding) of the credential that created it.
        self._session_owners: Dict[str, Tuple[str, str]] = {}
        # Monotonic time of each session's last request through this guard:
        # the eviction victim is the caller's own least-recently-used session.
        self._last_seen: Dict[str, float] = {}
        # Per-user admission locks (#4): one slow user cannot head-of-line block
        # session initialization for other users.
        self._user_locks_guard = asyncio.Lock()
        self._user_locks: Dict[str, asyncio.Lock] = {}

    async def _lock_for_user(self, username: Optional[str]) -> asyncio.Lock:
        key = username or ""
        async with self._user_locks_guard:
            lock = self._user_locks.get(key)
            if lock is None:
                lock = asyncio.Lock()
                self._user_locks[key] = lock
            return lock

    async def handle_asgi(self, scope, receive, send, next_app) -> None:
        """Pure-ASGI ownership gate + per-user fairness without buffering SSE streams."""
        state = scope.get("state") or {}
        username: Optional[str] = state.get("username")
        auth_binding: str = state.get("auth_binding") or ""
        req_headers = MutableHeaders(scope=scope)
        session_id = req_headers.get(MCP_SESSION_ID_HEADER)
        method = (scope.get("method") or "GET").upper()

        if session_id is not None:
            if not session_id.strip():
                refusal = JSONResponse(
                    {"error": "Invalid empty mcp-session-id header"}, status_code=400
                )
                await refusal(scope, receive, send)
                return
            self._reap_expired()
            if session_id in self._sdk._server_instances:
                refusal = await self._enforce_owner(session_id, username, auth_binding)
                if refusal is not None:
                    await refusal(scope, receive, send)
                    return
                self._last_seen[session_id] = time.monotonic()
            await next_app(scope, receive, send)
            return

        if method != "POST":
            await next_app(scope, receive, send)
            return

        # POST without mcp-session-id: serialize admission per username only.
        user_lock = await self._lock_for_user(username)
        locked = False
        await user_lock.acquire()
        locked = True
        try:
            await self._make_room_for_locked(username)

            async def send_and_bind(message):
                nonlocal locked
                if message["type"] == "http.response.start":
                    resp_headers = MutableHeaders(raw=message.get("headers", []))
                    new_sid = resp_headers.get(MCP_SESSION_ID_HEADER)
                    if new_sid:
                        bound = self._bind_session_id(new_sid, username, auth_binding)
                        if not bound:
                            await self._close_session(new_sid)
                    if locked:
                        locked = False
                        user_lock.release()
                await send(message)

            await next_app(scope, receive, send_and_bind)
        finally:
            if locked:
                user_lock.release()

    async def handle_request(self, request: Request, call_next) -> Response:
        """Ownership gate + per-user fairness for one authenticated /mcp request."""
        username: Optional[str] = getattr(request.state, "username", None)
        auth_binding: str = getattr(request.state, "auth_binding", "") or ""
        session_id = request.headers.get(MCP_SESSION_ID_HEADER)

        if session_id is not None:
            if not session_id.strip():
                return JSONResponse(
                    {"error": "Invalid empty mcp-session-id header"}, status_code=400
                )
            self._reap_expired()
            if session_id in self._sdk._server_instances:
                refusal = await self._enforce_owner(session_id, username, auth_binding)
                if refusal is not None:
                    return refusal
                self._last_seen[session_id] = time.monotonic()
            return await call_next(request)
        if request.method == "POST":
            user_lock = await self._lock_for_user(username)
            async with user_lock:
                await self._make_room_for_locked(username)
                response = await call_next(request)
                await self._bind_created_session_async(response, username, auth_binding)
                return response
        return await call_next(request)

    async def _enforce_owner(
        self, session_id: str, username: Optional[str], auth_binding: str = ""
    ) -> Optional[Response]:
        """Refuse (and for unbound/stale sessions, close) a foreign/stale session."""
        owner = self._session_owners.get(session_id)
        if owner is None:
            # Fail closed (#2): never let an untracked live SDK session through.
            await self._close_session(session_id)
            logger.warning(
                "Closed unbound /mcp session %.16s requested by %r", session_id, username
            )
            return JSONResponse(
                {"error": "Unbound or expired MCP session; initialize a new session"},
                status_code=401,
            )
        owner_name, owner_token_hash = owner
        if username == owner_name:
            if auth_binding and not hmac.compare_digest(
                owner_token_hash.encode("utf-8"), auth_binding.encode("utf-8")
            ):
                await self._close_session(session_id)
                logger.warning(
                    "Closed /mcp session %.16s of %r: credential binding mismatch",
                    session_id,
                    username,
                )
                return JSONResponse(
                    {
                        "error": "Session credential mismatch; re-authenticate and initialize a new session"
                    },
                    status_code=401,
                )
            current = self._users.get_user(username)
            if current is not None:
                if owner_token_hash.startswith("oauth:"):
                    gid = owner_token_hash[len("oauth:") :]
                    if self._oauth is None or any(
                        g["grant_id"] == gid for g in self._oauth.list_user_grants(username)
                    ):
                        return None
                elif current.token_hash == owner_token_hash:
                    return None
            # Same account, but the credential that created this session no
            # longer exists (token rotated/reset, grant revoked, account deleted).
            await self._close_session(session_id)
            logger.warning(
                "Closed /mcp session %.16s of %r: credential changed or revoked since creation",
                session_id,
                username,
            )
            return JSONResponse(
                {"error": "Session was created with a revoked token; re-authenticate and initialize a new session"},
                status_code=401,
            )
        # Different account: refuse WITHOUT touching the other user's session.
        logger.warning(
            "Refused /mcp session %.16s: requested by %r, owned by %r",
            session_id,
            username,
            owner_name,
        )
        return JSONResponse({"error": "Session belongs to another user"}, status_code=403)

    async def _make_room_for_locked(self, username: Optional[str]) -> None:
        """Caller holds the user's admission lock. At cap, evict LRU session."""
        if not username:
            return
        self._reap_expired()
        owned = self._owned_sessions(username)
        if len(owned) < self.max_per_user:
            return
        victim = min(owned, key=lambda sid: self._last_seen.get(sid, 0.0))
        await self._close_session(victim)
        logger.info(
            "Evicted /mcp session %.16s of %r at the per-user cap (%d)",
            victim,
            username,
            self.max_per_user,
        )

    async def _make_room_for(self, username: Optional[str]) -> None:
        """At the user's cap, evict their own least-recently-used session."""
        user_lock = await self._lock_for_user(username)
        async with user_lock:
            await self._make_room_for_locked(username)

    def _bind_session_id(
        self, new_session_id: str, username: Optional[str], auth_binding: str = ""
    ) -> bool:
        if not new_session_id:
            return False
        user = self._users.get_user(username) if username else None
        if not username or user is None:
            self._session_owners.pop(new_session_id, None)
            self._last_seen.pop(new_session_id, None)
            transport = self._sdk._server_instances.pop(new_session_id, None)
            if transport is not None and not transport.is_terminated:
                with suppress(RuntimeError):
                    asyncio.get_running_loop().create_task(transport.terminate())
            return False
        self._session_owners[new_session_id] = (username, auth_binding or user.token_hash)
        self._last_seen[new_session_id] = time.monotonic()
        return True

    def _bind_created_session(
        self, response: Response, username: Optional[str], auth_binding: str = ""
    ) -> None:
        """Bind a newly created session id to the (username, current credential binding)."""
        new_session_id = response.headers.get(MCP_SESSION_ID_HEADER)
        if new_session_id:
            self._bind_session_id(new_session_id, username, auth_binding)

    async def _bind_created_session_async(
        self, response: Response, username: Optional[str], auth_binding: str = ""
    ) -> None:
        new_session_id = response.headers.get(MCP_SESSION_ID_HEADER)
        if new_session_id and not self._bind_session_id(new_session_id, username, auth_binding):
            await self._close_session(new_session_id)

    def active_session_count(self) -> int:
        self._reap_expired()
        return len(self._sdk._server_instances)

    def _owned_sessions(self, username: str) -> List[str]:
        return [sid for sid, (owner, _h) in self._session_owners.items() if owner == username]

    def _reap_expired(self) -> None:
        """Drop owner/last-seen entries whose session the SDK already discarded."""
        for sid in [s for s in self._session_owners if s not in self._sdk._server_instances]:
            self._session_owners.pop(sid, None)
            self._last_seen.pop(sid, None)

    async def _close_session(self, session_id: str) -> None:
        """Terminate one transport and remove it from every tracking table."""
        self._session_owners.pop(session_id, None)
        self._last_seen.pop(session_id, None)
        transport = self._sdk._server_instances.pop(session_id, None)
        if transport is not None and not transport.is_terminated:
            with anyio.CancelScope(shield=True):
                await transport.terminate()

    async def drop_user_sessions(self, username: str) -> int:
        """Close and remove every /mcp session owned by ``username``."""
        user_lock = await self._lock_for_user(username)
        async with user_lock:
            self._reap_expired()
            owned = self._owned_sessions(username)
            for sid in owned:
                await self._close_session(sid)
        async with self._user_locks_guard:
            if self._user_locks.get(username) is user_lock and not user_lock.locked():
                self._user_locks.pop(username, None)
        if owned:
            logger.info("Dropped %d /mcp session(s) of %r", len(owned), username)
        return len(owned)


class SecurityHeadersMiddleware:
    """Baseline security headers + strict CSP + optional HSTS on every HTTP response."""

    _DEFAULT_HEADERS = (
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "no-referrer"),
        ("permissions-policy", "geolocation=(), microphone=(), camera=()"),
        (
            "content-security-policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; object-src 'none'; base-uri 'self'; "
            "frame-ancestors 'none'; form-action 'self'",
        ),
    )

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        use_hsts = secure_cookies_enabled() or scope.get("scheme") == "https"

        async def send_with_security_headers(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(raw=message["headers"])
                for name, value in self._DEFAULT_HEADERS:
                    if name not in headers:
                        headers[name] = value
                if use_hsts and "strict-transport-security" not in headers:
                    headers["strict-transport-security"] = "max-age=31536000; includeSubDomains"
            await send(message)

        await self.app(scope, receive, send_with_security_headers)


def create_app(custom_settings: Optional[Settings] = None):
    """Create and configure the MCP Starlette ASGI application."""
    global settings, logger, user_store, sync_manager, login_rate_limiter, collection_registry
    if custom_settings:
        settings = custom_settings
        logger = setup_logging(settings.log_level)
        enc_secret = get_encryption_secret(settings)
        user_store = UserStore(
            settings.users_file,
            encryption_secret=enc_secret or None,
            bootstrap_credentials_path=os.path.join(
                settings.data_dir, "initial-admin-password.txt"
            ),
            require_encryption=bool(enc_secret),
        )
        collection_registry = CollectionRegistry(
            data_dir=settings.data_dir,
            idle_timeout_minutes=settings.idle_timeout_minutes,
            max_open_collections=settings.max_open_collections,
            max_concurrent_syncs=settings.max_concurrent_syncs,
            backup_retention=settings.backup_retention,
            max_user_storage_bytes=settings.max_user_storage_mb * 1024 * 1024,
            max_user_media_files=settings.max_user_media_files,
        )
        sync_manager = SyncManager(collection_registry, user_store, settings)
    # Audit F-14: the login rate limiter is THIS app's instance. login_submit
    # closes over ``app_rate_limiter``, so a later create_app() rebinding the
    # ``login_rate_limiter`` module alias (kept only for backward-compatible
    # imports) can never move or reset this app's lockout state; the instance
    # is also published on app.state for introspection.
    app_rate_limiter = LoginRateLimiter()
    login_rate_limiter = app_rate_limiter

    # Captured AFTER the possible custom_settings rebind above, so the tool
    # wrappers always use the registry/manager THIS app owns — never a later
    # create_app()'s (same pattern as portal_registry below).
    tool_registry = collection_registry
    tool_sync_manager = sync_manager
    # Health-probe handles, captured like the tool wrappers: THIS app's store
    # and data dir, never a later create_app()'s.
    health_store = user_store
    health_data_dir = settings.data_dir

    mcp = MCPServer(
        name="anki-mcp",
        version="1.0.0",
        description="Self-hosted Anki Desktop Model Context Protocol (MCP) server",
        instructions=SERVER_INSTRUCTIONS,
    )

    # -- Two-layer tool gate + usage logging (wraps EVERY tool below) --------
    #
    # Each @mcp.tool registration is wrapped by _tool_guard BETWEEN the SDK
    # decorator and the function: @mcp.tool derives the client-visible schema
    # from the ORIGINAL signature (inspect.signature follows functools.wraps'
    # __wrapped__), so tool names and schemas are unchanged, while every call
    # passes through three things the wrapper owns:
    #   1. deny-gate — the admin's global rules (ToolPolicyStore) UNIONED with
    #      the account's own rules (User.disabled_tool_patterns); either match
    #      refuses the call with a structured error naming rule and layer;
    #   2. pre-tool sync — a full two-way sync with AnkiWeb first, so the tool
    #      operates on current data AND pending local changes are pushed
    #      (fail-open; SYNC_BEFORE_TOOLS to tune; sync_collection is its own
    #      sync and skips this step);
    #   3. usage log — every call (reads included, refusals too) is recorded
    #      to the per-user log the portal's Tools page renders.
    # Captured app-locally like tool_registry above: a later create_app()'s
    # stores must never gate or log this app's calls.
    gating_store = user_store
    tool_policy_store = ToolPolicyStore(os.path.join(settings.data_dir, "tool_policy.json"))
    tool_usage_log = ToolUsageLogger(settings.data_dir)

    def _disabled_by(tool_name: str, username: str) -> Optional[Tuple[str, str]]:
        """(layer, rule) of the first matching deny rule, or None.

        Global rules are checked first (failing closed if ``tool_policy.json``
        is corrupt or unreadable, #35).
        """
        if tool_policy_store.is_corrupt():
            return "global rule", "<corrupt tool_policy.json — all tools denied until repaired in /admin>"
        rule = matching_rule(tool_name, tool_policy_store.get_patterns())
        if rule is not None:
            return "global rule", rule
        user = gating_store.get(username)
        if user is not None:
            rule = matching_rule(tool_name, user.disabled_tool_patterns)
            if rule is not None:
                return "your rule", rule
        return None

    def _tool_guard(fn):
        """Schema-preserving per-tool wrapper: deny-gate + pre-tool sync + usage-log."""
        tool_name = fn.__name__

        @functools.wraps(fn)
        async def _guarded(*args, **kwargs):
            ctx = kwargs.get("ctx")
            username = _username_from_context(ctx) if ctx is not None else None
            if username is None:
                return _unauthorized_tool_response()
            blocked = _disabled_by(tool_name, username)
            if blocked is not None:
                layer, rule = blocked
                await tool_usage_log.record(
                    username,
                    tool_name,
                    ok=False,
                    duration_ms=0,
                    error=f"refused: disabled by {layer} {rule!r}",
                )
                return {
                    "success": False,
                    "error": (
                        f"Tool '{tool_name}' is disabled (matched {layer} '{rule}'). "
                        "Global rules are set by the server admin; your own rules "
                        "can be changed on the web portal's Tools page."
                    ),
                    "error_type": "ToolDisabledError",
                }
            started = time.monotonic()
            try:
                if tool_name not in ("sync_collection", "get_sync_status"):
                    # Two-way sync with AnkiWeb BEFORE the tool runs (#11 skips
                    # get_sync_status as well so inspecting status performs no I/O).
                    if _disabled_by("sync_collection", username) is None:
                        await tool_sync_manager.sync_before_tool(username)
                    else:
                        logger.debug(
                            "Pre-tool sync skipped for %r: a tool rule disables sync_collection",
                            username,
                        )
                result = await fn(*args, **kwargs)
            except Exception as e:
                # The wrappers convert expected failures themselves; this arm
                # only sees wrapper bugs. Log it, then let the SDK's generic
                # error path take over (same posture as before the wrapper).
                await tool_usage_log.record(
                    username,
                    tool_name,
                    ok=False,
                    duration_ms=int((time.monotonic() - started) * 1000),
                    error=f"unhandled {type(e).__name__}: {redact_string(str(e))}",
                )
                raise
            failed = isinstance(result, dict) and result.get("success") is False
            await tool_usage_log.record(
                username,
                tool_name,
                ok=not failed,
                duration_ms=int((time.monotonic() - started) * 1000),
                error=str(result.get("error") or result.get("message") or "") if failed else None,
            )
            return result

        return _guarded

    # 1. list_decks
    @mcp.tool(
        description="List all available decks and their IDs in the Anki collection.",
        annotations=_READ_ONLY_HINT,
    )
    @_tool_guard
    async def list_decks(ctx: Context) -> Dict[str, Any]:
        username = _username_from_context(ctx)
        if username is None:
            return _unauthorized_tool_response()
        try:
            return await deck_tools.list_decks(tool_registry, username)
        except Exception as e:
            return _tool_error_response(e)

    # 2. search_notes
    @mcp.tool(
        description=(
            "Search notes in the collection by Anki query with bounded pagination. "
            "Every result includes note_id, model_name, tags, and all field values — "
            "prefer this over find_cards plus repeated get_note when you need note "
            "content. Optional fields=[...] projects each note down to the named "
            "fields (names missing from a note's type are omitted for that note) to "
            "shrink large result sets."
        ),
        annotations=_READ_ONLY_HINT,
    )
    @_tool_guard
    async def search_notes(
        query: str,
        limit: int = 50,
        offset: int = 0,
        fields: Optional[List[str]] = None,
        ctx: Context = None,
    ) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            SearchNotesInput(query=query, limit=limit, offset=offset, fields=fields)
            return await note_tools.search_notes(tool_registry, username, query, limit, offset, fields)
        except Exception as e:
            return _tool_error_response(e)

    # 3. get_note
    @mcp.tool(
        description=(
            "Retrieve details and fields for a specific note by ID (single note; "
            "use get_notes to fetch a batch of IDs in one call)."
        ),
        annotations=_READ_ONLY_HINT,
    )
    @_tool_guard
    async def get_note(note_id: int, ctx: Context = None) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            GetNoteInput(note_id=note_id)
            return await note_tools.get_note(tool_registry, username, note_id)
        except Exception as e:
            return _tool_error_response(e)

    # 3b. get_notes (batch)
    @mcp.tool(
        description=(
            "Retrieve details and fields for multiple notes by ID in one call "
            "(batch get_note, max 500 IDs). Returns the found notes in request "
            "order — note_id, model_name, tags, and all fields — plus a missing "
            "list of IDs that are not in the collection."
        ),
        annotations=_READ_ONLY_HINT,
    )
    @_tool_guard
    async def get_notes(note_ids: List[int], ctx: Context = None) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            GetNotesInput(note_ids=note_ids)
            return await note_tools.get_notes(tool_registry, username, note_ids)
        except Exception as e:
            return _tool_error_response(e)

    # 4. get_collection_stats
    @mcp.tool(
        description="Get reliably supported collection statistics and deck summaries.",
        annotations=_READ_ONLY_HINT,
    )
    @_tool_guard
    async def get_collection_stats(ctx: Context) -> Dict[str, Any]:
        username = _username_from_context(ctx)
        if username is None:
            return _unauthorized_tool_response()
        try:
            return await stats_tools.get_collection_stats(tool_registry, username)
        except Exception as e:
            return _tool_error_response(e)

    # 5. sync_collection
    @mcp.tool(
        description="Two-way sync with official AnkiWeb: pushes local changes and pulls remote ones. "
        "Every other tool already runs this same two-way sync automatically before it runs (at most "
        "once per TTL window, accounts with saved credentials only), so changes made through other "
        "tools are pushed to AnkiWeb automatically within one SYNC_BEFORE_TOOLS_TTL_SECONDS window "
        "after they are made — call this to push immediately after a batch of mutating tools, or "
        "when AnkiWeb reports full_sync_required. Requires AnkiWeb credentials saved in "
        "the web portal. If the result reports full_sync_required: true, AnkiWeb demands a full sync "
        "with a direction only the account owner may choose — retry once with full_sync_direction="
        "'upload' (replace AnkiWeb's copy with this service's collection) or 'download' (replace "
        "this service's collection with AnkiWeb's; a local backup is taken first). The argument is "
        "ignored for regular syncs. Optional idempotency_key prevents duplicate retries.",
        annotations=_NON_DESTRUCTIVE_WRITE_HINT,
    )
    @_tool_guard
    async def sync_collection(
        full_sync_direction: Optional[str] = None,
        idempotency_key: Optional[str] = None,
        ctx: Context = None,
    ) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = SyncCollectionInput(
                full_sync_direction=full_sync_direction,
                idempotency_key=idempotency_key,
            )
            return await sync_tools.sync_collection(
                tool_sync_manager, username, parsed.full_sync_direction, parsed.idempotency_key
            )
        except Exception as e:
            return _tool_error_response(e)

    # 6. add_notes
    @mcp.tool(
        description="Add notes to the collection with duplicate prevention and per-user idempotency."
                     + LOCAL_UNTIL_SYNCED_SUFFIX,
        annotations=_NON_DESTRUCTIVE_WRITE_HINT,
    )
    @_tool_guard
    async def add_notes(
        notes: List[Dict[str, Any]],
        idempotency_key: Optional[str] = None,
        allow_duplicates: bool = False,
        ctx: Context = None,
    ) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            # Validate the full batch (non-empty, <=250 notes, field shapes) up front
            parsed_input = AddNotesInput(notes=notes, idempotency_key=idempotency_key, allow_duplicates=allow_duplicates)
            res = await note_tools.add_notes(
                tool_sync_manager, tool_registry, username,
                parsed_input.notes, parsed_input.idempotency_key, parsed_input.allow_duplicates,
            )
            return res.model_dump()
        except Exception as e:
            return _tool_error_response(e)

    # 7. update_note_fields
    @mcp.tool(
        description="Update fields on an existing note." + LOCAL_UNTIL_SYNCED_SUFFIX,
        annotations=_IDEMPOTENT_WRITE_HINT,
    )
    @_tool_guard
    async def update_note_fields(note_id: int, fields: Dict[str, str], ctx: Context = None) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            UpdateNoteFieldsInput(note_id=note_id, fields=fields)
            res = await note_tools.update_note_fields(tool_sync_manager, tool_registry, username, note_id, fields)
            return res.model_dump()
        except Exception as e:
            return _tool_error_response(e)

    # 8. add_tags
    @mcp.tool(
        description="Add tags to notes." + LOCAL_UNTIL_SYNCED_SUFFIX,
        annotations=_IDEMPOTENT_WRITE_HINT,
    )
    @_tool_guard
    async def add_tags(note_ids: List[int], tags: List[str], ctx: Context = None) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = AddTagsInput(note_ids=note_ids, tags=tags)
            res = await note_tools.add_tags(tool_sync_manager, tool_registry, username, parsed.note_ids, parsed.tags)
            return res.model_dump()
        except Exception as e:
            return _tool_error_response(e)

    # 9. create_deck
    @mcp.tool(
        description="Create a deck ('Parent::Child' creates subdecks); an existing name resolves to its ID."
                     + LOCAL_UNTIL_SYNCED_SUFFIX,
        annotations=_IDEMPOTENT_WRITE_HINT,
    )
    @_tool_guard
    async def create_deck(deck_name: str, ctx: Context = None) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = CreateDeckInput(deck_name=deck_name)
            res = await deck_tools.create_deck(tool_sync_manager, tool_registry, username, parsed.deck_name)
            return res.model_dump()
        except Exception as e:
            return _tool_error_response(e)

    # 10. rename_deck
    @mcp.tool(
        description="Rename a deck (subdecks follow). DESTRUCTIVE: requires confirm=true; a "
        "pre-rename-deck snapshot backup is taken first and the rename is aborted if it fails."
        + LOCAL_UNTIL_SYNCED_SUFFIX,
        annotations=_NON_DESTRUCTIVE_WRITE_HINT,
    )
    @_tool_guard
    async def rename_deck(deck_id: int, new_name: str, confirm: bool = False, ctx: Context = None) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = RenameDeckInput(deck_id=deck_id, new_name=new_name, confirm=confirm)
            res = await deck_tools.rename_deck(
                tool_sync_manager, tool_registry, username, parsed.deck_id, parsed.new_name, parsed.confirm
            )
            return res.model_dump()
        except Exception as e:
            return _tool_error_response(e)

    # 11. delete_deck
    @mcp.tool(
        description="Delete a deck, its subdecks and all their cards (the Default deck can never be "
        "deleted). DESTRUCTIVE: requires confirm=true; a pre-delete-deck snapshot backup is taken "
        "first and the deletion is aborted if it fails."
        + LOCAL_UNTIL_SYNCED_SUFFIX,
        annotations=_DESTRUCTIVE_HINT,
    )
    @_tool_guard
    async def delete_deck(deck_id: int, confirm: bool = False, ctx: Context = None) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = DeleteDeckInput(deck_id=deck_id, confirm=confirm)
            res = await deck_tools.delete_deck(
                tool_sync_manager, tool_registry, username, parsed.deck_id, parsed.confirm
            )
            return res.model_dump()
        except Exception as e:
            return _tool_error_response(e)

    # 12. delete_notes
    @mcp.tool(
        description="Delete notes and their cards by ID; missing IDs are reported, not fatal. "
        "DESTRUCTIVE: requires confirm=true; a pre-delete-notes snapshot backup is taken first "
        "and the deletion is aborted if it fails."
        + LOCAL_UNTIL_SYNCED_SUFFIX,
        annotations=_DESTRUCTIVE_HINT,
    )
    @_tool_guard
    async def delete_notes(
        note_ids: List[int],
        confirm: bool = False,
        idempotency_key: Optional[str] = None,
        ctx: Context = None,
    ) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = DeleteNotesInput(note_ids=note_ids, confirm=confirm, idempotency_key=idempotency_key)
            res = await note_tools.delete_notes(
                tool_sync_manager, tool_registry, username,
                parsed.note_ids, parsed.confirm, parsed.idempotency_key,
            )
            return res.model_dump()
        except Exception as e:
            return _tool_error_response(e)

    # 13. remove_tags
    @mcp.tool(
        description="Remove tags from notes." + LOCAL_UNTIL_SYNCED_SUFFIX,
        annotations=_IDEMPOTENT_WRITE_HINT,
    )
    @_tool_guard
    async def remove_tags(note_ids: List[int], tags: List[str], ctx: Context = None) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = RemoveTagsInput(note_ids=note_ids, tags=tags)
            res = await note_tools.remove_tags(tool_sync_manager, tool_registry, username, parsed.note_ids, parsed.tags)
            return res.model_dump()
        except Exception as e:
            return _tool_error_response(e)

    # 14. list_note_types
    @mcp.tool(
        description="List note types with their field names and card templates.",
        annotations=_READ_ONLY_HINT,
    )
    @_tool_guard
    async def list_note_types(ctx: Context) -> Dict[str, Any]:
        username = _username_from_context(ctx)
        if username is None:
            return _unauthorized_tool_response()
        try:
            return await note_tools.list_note_types(tool_registry, username)
        except Exception as e:
            return _tool_error_response(e)

    # 15. create_note_type
    @mcp.tool(
        description="Create a note type from field names and card templates (omit templates for a "
        "default single template over the first two fields). Refuses an existing name."
        + LOCAL_UNTIL_SYNCED_SUFFIX,
        annotations=_NON_DESTRUCTIVE_WRITE_HINT,
    )
    @_tool_guard
    async def create_note_type(
        name: str,
        fields: List[str],
        templates: Optional[List[Dict[str, str]]] = None,
        ctx: Context = None,
    ) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed_templates = (
                [TemplateInput(**t) for t in templates] if templates is not None else None
            )
            parsed = CreateNoteTypeInput(name=name, fields=fields, templates=parsed_templates)
            res = await note_tools.create_note_type(
                tool_sync_manager, tool_registry, username, parsed.name, parsed.fields, parsed.templates
            )
            return res.model_dump()
        except Exception as e:
            return _tool_error_response(e)

    # 16. find_cards
    @mcp.tool(
        description="Search cards by Anki query with bounded pagination.",
        annotations=_READ_ONLY_HINT,
    )
    @_tool_guard
    async def find_cards(query: str, limit: int = 50, offset: int = 0, ctx: Context = None) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = FindCardsInput(query=query, limit=limit, offset=offset)
            return await cards_tools.find_cards(tool_registry, username, parsed.query, parsed.limit, parsed.offset)
        except Exception as e:
            return _tool_error_response(e)

    # 17. get_card
    @mcp.tool(
        description="Retrieve a card's fields, rendered question/answer, and scheduling state.",
        annotations=_READ_ONLY_HINT,
    )
    @_tool_guard
    async def get_card(card_id: int, ctx: Context = None) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            GetCardInput(card_id=card_id)
            return await cards_tools.get_card(tool_registry, username, card_id)
        except Exception as e:
            return _tool_error_response(e)

    # 18. suspend_cards
    @mcp.tool(
        description="Suspend cards so they leave the review queue until unsuspended."
        + LOCAL_UNTIL_SYNCED_SUFFIX,
        annotations=_IDEMPOTENT_WRITE_HINT,
    )
    @_tool_guard
    async def suspend_cards(card_ids: List[int], ctx: Context = None) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = SuspendCardsInput(card_ids=card_ids)
            res = await cards_tools.suspend_cards(tool_sync_manager, tool_registry, username, parsed.card_ids)
            return res.model_dump()
        except Exception as e:
            return _tool_error_response(e)

    # 19. unsuspend_cards
    @mcp.tool(
        description="Unsuspend previously suspended cards." + LOCAL_UNTIL_SYNCED_SUFFIX,
        annotations=_IDEMPOTENT_WRITE_HINT,
    )
    @_tool_guard
    async def unsuspend_cards(card_ids: List[int], ctx: Context = None) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = SuspendCardsInput(card_ids=card_ids)
            res = await cards_tools.unsuspend_cards(tool_sync_manager, tool_registry, username, parsed.card_ids)
            return res.model_dump()
        except Exception as e:
            return _tool_error_response(e)

    # 20. set_due_date
    @mcp.tool(
        description="Set cards' due date to N days from today ('3') or a random range ('0-2')."
                     + LOCAL_UNTIL_SYNCED_SUFFIX,
        annotations=_IDEMPOTENT_WRITE_HINT,
    )
    @_tool_guard
    async def set_due_date(card_ids: List[int], days: str, ctx: Context = None) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = SetDueDateInput(card_ids=card_ids, days=days)
            res = await cards_tools.set_due_date(tool_sync_manager, tool_registry, username, parsed.card_ids, parsed.days)
            return res.model_dump()
        except Exception as e:
            return _tool_error_response(e)

    # 21. move_cards
    @mcp.tool(
        description="Move cards to another deck (target deck must exist)." + LOCAL_UNTIL_SYNCED_SUFFIX,
        annotations=_IDEMPOTENT_WRITE_HINT,
    )
    @_tool_guard
    async def move_cards(card_ids: List[int], deck_id: int, ctx: Context = None) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = MoveCardsInput(card_ids=card_ids, deck_id=deck_id)
            res = await cards_tools.move_cards(tool_sync_manager, tool_registry, username, parsed.card_ids, parsed.deck_id)
            return res.model_dump()
        except Exception as e:
            return _tool_error_response(e)

    # 22. get_review_queue
    @mcp.tool(
        description="Fetch the scheduler's current review queue with capped questions. "
        "The queue covers exactly ONE deck (subdecks included): pass deck (a deck name "
        "from list_decks) to review that deck; without it the collection's currently "
        "selected deck is used, which on a fresh collection is 'Default' and usually "
        "empty. The response names the deck the queue came from.",
        annotations=_READ_ONLY_HINT,
    )
    @_tool_guard
    async def get_review_queue(
        limit: int = 10, deck: Optional[str] = None, ctx: Context = None
    ) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = ReviewQueueInput(limit=limit, deck=deck)
            return await cards_tools.get_review_queue(tool_registry, username, parsed.limit, parsed.deck)
        except Exception as e:
            return _tool_error_response(e)

    # 23. answer_card
    @mcp.tool(
        description="Answer a queued card with rating 1=Again, 2=Hard, 3=Good, 4=Easy (v3 scheduler). "
        "By default the card's OWN deck's queue is consulted, so any currently due card "
        "can be answered; pass deck to require the card to be queued in that deck. "
        "Only the first 50 queued cards of the deck are considered, so a card deeper in a "
        "long queue is refused until it reaches the front. remaining_in_queue reports the "
        "deck's true remaining queue (new + learning + review counts) — a just-answered "
        "card that re-enters today's learning queue is still counted. Pass elapsed_ms (optional, "
        "100-600000 ms) to record accurate review duration."
        + LOCAL_UNTIL_SYNCED_SUFFIX,
        annotations=_NON_DESTRUCTIVE_WRITE_HINT,
    )
    @_tool_guard
    async def answer_card(
        card_id: int,
        rating: int,
        deck: Optional[str] = None,
        idempotency_key: Optional[str] = None,
        elapsed_ms: Optional[int] = None,
        ctx: Context = None,
    ) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = AnswerCardInput(
                card_id=card_id,
                rating=rating,
                deck=deck,
                idempotency_key=idempotency_key,
                elapsed_ms=elapsed_ms,
            )
            res = await cards_tools.answer_card(
                tool_sync_manager, tool_registry, username,
                parsed.card_id, parsed.rating, parsed.deck, parsed.idempotency_key, parsed.elapsed_ms,
            )
            return res.model_dump()
        except Exception as e:
            return _tool_error_response(e)

    # 24. store_media_file
    @mcp.tool(
        description="Store a media file (standard base64, capped by MEDIA_MAX_BYTES, "
        "default 16 MiB decoded, single-segment filename); returns the actual stored name."
        + LOCAL_UNTIL_SYNCED_SUFFIX,
        annotations=_NON_DESTRUCTIVE_WRITE_HINT,
    )
    @_tool_guard
    async def store_media_file(filename: str, data_base64: str, ctx: Context = None) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = StoreMediaInput(filename=filename, data_base64=data_base64)
            res = await media_tools.store_media_file(
                tool_sync_manager, tool_registry, username, parsed.filename, parsed.data_base64
            )
            return res.model_dump()
        except Exception as e:
            return _tool_error_response(e)

    # 25. get_media_file
    @mcp.tool(
        description="Read a media file back as base64 (files over MEDIA_MAX_BYTES, default 16 MiB, are refused).",
        annotations=_READ_ONLY_HINT,
    )
    @_tool_guard
    async def get_media_file(filename: str, ctx: Context = None) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = GetMediaInput(filename=filename)
            return await media_tools.get_media_file(tool_registry, username, parsed.filename)
        except Exception as e:
            return _tool_error_response(e)

    # 26. list_media_files
    @mcp.tool(
        description="List media filenames (sorted), capped at the requested limit.",
        annotations=_READ_ONLY_HINT,
    )
    @_tool_guard
    async def list_media_files(limit: int = 200, ctx: Context = None) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = ListMediaInput(limit=limit)
            return await media_tools.list_media_files(tool_registry, username, parsed.limit)
        except Exception as e:
            return _tool_error_response(e)

    # 27. preview_note_type_change
    @mcp.tool(
        description="Preview changing the note type of selected notes (read-only): returns the old "
        "and new note type names, the resolved field/template mapping, and warnings listing every "
        "old field whose content would be discarded and every old template whose cards would be "
        "deleted. Unmapped old content is discarded and cards regenerate on the new note type; "
        "always run this before change_note_type. Pass the same field_map/template_map you will "
        "pass to change_note_type so the preview reflects the mapped change.",
        annotations=_READ_ONLY_HINT,
    )
    @_tool_guard
    async def preview_note_type_change(
        new_note_type: str,
        note_ids: Optional[List[int]] = None,
        query: Optional[str] = None,
        field_map: Optional[Dict[str, Optional[str]]] = None,
        template_map: Optional[Dict[str, Optional[str]]] = None,
        ctx: Context = None,
    ) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = PreviewNoteTypeChangeInput(
                new_note_type=new_note_type, note_ids=note_ids, query=query,
                field_map=field_map, template_map=template_map,
            )
            return await note_tools.preview_note_type_change(
                tool_registry, username, parsed.new_note_type, parsed.note_ids, parsed.query,
                field_map=parsed.field_map, template_map=parsed.template_map,
            )
        except Exception as e:
            return _tool_error_response(e)

    # 28. change_note_type
    @mcp.tool(
        description="Change the note type of selected notes with an explicit field/template mapping "
        "(new field name -> old field name, or null to discard; omitted maps use the positional "
        "default). DESTRUCTIVE: unmapped old content is discarded, cards regenerate on the new note "
        "type, and cards of unmapped old templates are deleted — run preview_note_type_change first. "
        "Requires confirm=true; a pre-change-note-type snapshot backup is taken first and the change "
        "is aborted if it fails."
        + LOCAL_UNTIL_SYNCED_SUFFIX,
        annotations=_DESTRUCTIVE_HINT,
    )
    @_tool_guard
    async def change_note_type(
        new_note_type: str,
        note_ids: Optional[List[int]] = None,
        query: Optional[str] = None,
        field_map: Optional[Dict[str, Optional[str]]] = None,
        template_map: Optional[Dict[str, Optional[str]]] = None,
        confirm: bool = False,
        idempotency_key: Optional[str] = None,
        ctx: Context = None,
    ) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = ChangeNoteTypeInput(
                new_note_type=new_note_type, note_ids=note_ids, query=query,
                field_map=field_map, template_map=template_map,
                confirm=confirm, idempotency_key=idempotency_key,
            )
            res = await note_tools.change_note_type(
                tool_sync_manager, tool_registry, username,
                parsed.new_note_type, parsed.note_ids, parsed.query,
                parsed.field_map, parsed.template_map, parsed.confirm, parsed.idempotency_key,
            )
            return res.model_dump()
        except Exception as e:
            return _tool_error_response(e)

    # 29. find_and_replace
    @mcp.tool(
        description="Find and replace text across the fields of up to 2000 notes at once, selected by "
        "note IDs or an Anki query (selections may span note types). search is plain text or, with "
        "regex=true, a regular expression (max 500 chars) whose capture groups the replacement can reference as "
        "$1, $2, ... (Rust regex syntax); match_case makes matching case-sensitive. field_name "
        "restricts the replace to that one field (omit it for all fields). Pass dry_run=true to preview "
        "affected notes/fields without modifying the collection; live replacement requires confirm=true "
        "(a pre-find-and-replace snapshot is taken first) and accepts optional idempotency_key."
        + LOCAL_UNTIL_SYNCED_SUFFIX,
        annotations=_DESTRUCTIVE_HINT,
    )
    @_tool_guard
    async def find_and_replace(
        search: str,
        replacement: str = "",
        note_ids: Optional[List[int]] = None,
        query: Optional[str] = None,
        regex: bool = False,
        field_name: Optional[str] = None,
        match_case: bool = False,
        dry_run: bool = False,
        confirm: bool = False,
        idempotency_key: Optional[str] = None,
        ctx: Context = None,
    ) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = FindAndReplaceInput(
                search=search, replacement=replacement, note_ids=note_ids, query=query,
                regex=regex, field_name=field_name, match_case=match_case,
                dry_run=dry_run, confirm=confirm, idempotency_key=idempotency_key,
            )
            res = await note_tools.find_and_replace(
                tool_sync_manager, tool_registry, username,
                parsed.search, parsed.replacement, parsed.note_ids, parsed.query,
                parsed.regex, parsed.field_name, parsed.match_case,
                parsed.dry_run, parsed.confirm, parsed.idempotency_key,
            )
            return res.model_dump()
        except Exception as e:
            return _tool_error_response(e)

    # 30. find_duplicates
    @mcp.tool(
        description="Report duplicate notes (read-only): groups notes that share the same value in "
        "field_name (matched case-insensitively across note types, HTML-stripped; empty values "
        "never group), optionally narrowed by an Anki search prefilter. Returns the total group "
        "count and one requested page of {field_value, note_ids} groups — useful to clean up "
        "before or after a mass edit.",
        annotations=_READ_ONLY_HINT,
    )
    @_tool_guard
    async def find_duplicates(
        field_name: str,
        search: str = "",
        limit: int = 100,
        offset: int = 0,
        ctx: Context = None,
    ) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = FindDuplicatesInput(field_name=field_name, search=search, limit=limit, offset=offset)
            return await note_tools.find_duplicates(
                tool_registry, username, parsed.field_name, parsed.search, parsed.limit, parsed.offset
            )
        except Exception as e:
            return _tool_error_response(e)

    # 31. get_note_type
    @mcp.tool(
        description="Show full detail for one note type (read-only): id, standard/cloze type, "
        "fields with ordinals, templates with question/answer formats, CSS, sort field, and the "
        "number of notes using it.",
        annotations=_READ_ONLY_HINT,
    )
    @_tool_guard
    async def get_note_type(name: str, ctx: Context = None) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = GetNoteTypeInput(name=name)
            return await notetype_tools.get_note_type(tool_registry, username, parsed.name)
        except Exception as e:
            return _tool_error_response(e)

    # 32. update_note_type
    @mcp.tool(
        description="Edit an existing note type: rename it (must not collide with another note "
        "type), replace its CSS, edit existing card templates (rename / question / answer), and "
        "set the sort field. Rendering-level edits only — fields and templates are neither added "
        "nor removed, and no note content changes."
        + LOCAL_UNTIL_SYNCED_SUFFIX,
        annotations=_NON_DESTRUCTIVE_WRITE_HINT,
    )
    @_tool_guard
    async def update_note_type(
        name: str,
        new_name: Optional[str] = None,
        css: Optional[str] = None,
        template_updates: Optional[List[Dict[str, Any]]] = None,
        sort_field: Optional[str] = None,
        ctx: Context = None,
    ) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed_updates = (
                [TemplateUpdateInput(**u) for u in template_updates]
                if template_updates is not None
                else None
            )
            parsed = UpdateNoteTypeInput(
                name=name, new_name=new_name, css=css,
                template_updates=parsed_updates, sort_field=sort_field,
            )
            res = await notetype_tools.update_note_type(
                tool_sync_manager, tool_registry, username,
                parsed.name, parsed.new_name, parsed.css, parsed.template_updates, parsed.sort_field,
            )
            return res.model_dump()
        except Exception as e:
            return _tool_error_response(e)

    # 33. add_note_type_field
    @mcp.tool(
        description="Add a new empty field to a note type, appended at the end or inserted at a "
        "0-based position. Existing notes get an empty value for it."
        + LOCAL_UNTIL_SYNCED_SUFFIX,
        annotations=_NON_DESTRUCTIVE_WRITE_HINT,
    )
    @_tool_guard
    async def add_note_type_field(
        note_type: str,
        field_name: str,
        position: Optional[int] = None,
        ctx: Context = None,
    ) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = AddNoteTypeFieldInput(note_type=note_type, field_name=field_name, position=position)
            res = await notetype_tools.add_note_type_field(
                tool_sync_manager, tool_registry, username,
                parsed.note_type, parsed.field_name, parsed.position,
            )
            return res.model_dump()
        except Exception as e:
            return _tool_error_response(e)

    # 34. remove_note_type_field
    @mcp.tool(
        description="Remove a field from a note type. DESTRUCTIVE: the field's content is deleted "
        "on EVERY note of the type, and the last remaining field cannot be removed. Requires "
        "confirm=true; a pre-remove-note-type-field snapshot backup is taken first and the removal "
        "is aborted if it fails."
        + LOCAL_UNTIL_SYNCED_SUFFIX,
        annotations=_DESTRUCTIVE_HINT,
    )
    @_tool_guard
    async def remove_note_type_field(
        note_type: str,
        field_name: str,
        confirm: bool = False,
        ctx: Context = None,
    ) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = RemoveNoteTypeFieldInput(note_type=note_type, field_name=field_name, confirm=confirm)
            res = await notetype_tools.remove_note_type_field(
                tool_sync_manager, tool_registry, username,
                parsed.note_type, parsed.field_name, parsed.confirm,
            )
            return res.model_dump()
        except Exception as e:
            return _tool_error_response(e)

    # 35. rename_note_type_field
    @mcp.tool(
        description="Rename a field of a note type (template references to the old name are NOT "
        "rewritten — update templates afterwards if needed). The new name must not collide with "
        "another field of the same type."
        + LOCAL_UNTIL_SYNCED_SUFFIX,
        annotations=_NON_DESTRUCTIVE_WRITE_HINT,
    )
    @_tool_guard
    async def rename_note_type_field(
        note_type: str,
        field_name: str,
        new_name: str,
        ctx: Context = None,
    ) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = RenameNoteTypeFieldInput(
                note_type=note_type, field_name=field_name, new_name=new_name,
            )
            res = await notetype_tools.rename_note_type_field(
                tool_sync_manager, tool_registry, username,
                parsed.note_type, parsed.field_name, parsed.new_name,
            )
            return res.model_dump()
        except Exception as e:
            return _tool_error_response(e)

    # 36. reposition_note_type_field
    @mcp.tool(
        description="Move a field of a note type to a new 0-based position (0..field count - 1); "
        "every note keeps its values, only the field order changes."
        + LOCAL_UNTIL_SYNCED_SUFFIX,
        annotations=_IDEMPOTENT_WRITE_HINT,
    )
    @_tool_guard
    async def reposition_note_type_field(
        note_type: str,
        field_name: str,
        index: int,
        ctx: Context = None,
    ) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = RepositionNoteTypeFieldInput(note_type=note_type, field_name=field_name, index=index)
            res = await notetype_tools.reposition_note_type_field(
                tool_sync_manager, tool_registry, username,
                parsed.note_type, parsed.field_name, parsed.index,
            )
            return res.model_dump()
        except Exception as e:
            return _tool_error_response(e)

    # 37. add_note_type_template
    @mcp.tool(
        description="Add a card template (name, question format, answer format) to a note type, "
        "appended at the end or inserted at a 0-based position. Cards for existing notes are "
        "generated by Anki's usual template logic."
        + LOCAL_UNTIL_SYNCED_SUFFIX,
        annotations=_NON_DESTRUCTIVE_WRITE_HINT,
    )
    @_tool_guard
    async def add_note_type_template(
        note_type: str,
        name: str,
        front: str,
        back: str,
        position: Optional[int] = None,
        ctx: Context = None,
    ) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = AddNoteTypeTemplateInput(
                note_type=note_type,
                template=TemplateInput(name=name, front=front, back=back),
                position=position,
            )
            res = await notetype_tools.add_note_type_template(
                tool_sync_manager, tool_registry, username,
                parsed.note_type, parsed.template, parsed.position,
            )
            return res.model_dump()
        except Exception as e:
            return _tool_error_response(e)

    # 38. remove_note_type_template
    @mcp.tool(
        description="Remove a card template from a note type. DESTRUCTIVE: the cards generated by "
        "that template are deleted, and the last remaining template cannot be removed. Requires "
        "confirm=true; a pre-remove-note-type-template snapshot backup is taken first and the "
        "removal is aborted if it fails."
        + LOCAL_UNTIL_SYNCED_SUFFIX,
        annotations=_DESTRUCTIVE_HINT,
    )
    @_tool_guard
    async def remove_note_type_template(
        note_type: str,
        template_name: str,
        confirm: bool = False,
        ctx: Context = None,
    ) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = RemoveNoteTypeTemplateInput(
                note_type=note_type, template_name=template_name, confirm=confirm,
            )
            res = await notetype_tools.remove_note_type_template(
                tool_sync_manager, tool_registry, username,
                parsed.note_type, parsed.template_name, parsed.confirm,
            )
            return res.model_dump()
        except Exception as e:
            return _tool_error_response(e)

    # 39. reposition_note_type_template
    @mcp.tool(
        description="Move a card template of a note type to a new 0-based position "
        "(0..template count - 1); existing cards follow their template."
        + LOCAL_UNTIL_SYNCED_SUFFIX,
        annotations=_IDEMPOTENT_WRITE_HINT,
    )
    @_tool_guard
    async def reposition_note_type_template(
        note_type: str,
        template_name: str,
        index: int,
        ctx: Context = None,
    ) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = RepositionNoteTypeTemplateInput(
                note_type=note_type, template_name=template_name, index=index,
            )
            res = await notetype_tools.reposition_note_type_template(
                tool_sync_manager, tool_registry, username,
                parsed.note_type, parsed.template_name, parsed.index,
            )
            return res.model_dump()
        except Exception as e:
            return _tool_error_response(e)

    # 40. delete_note_type
    @mcp.tool(
        description="Delete an UNUSED note type (zero notes). DESTRUCTIVE: requires confirm=true; "
        "a pre-delete-note-type snapshot backup is taken first and the deletion is aborted if it "
        "fails. Note types with notes on them are refused — change or delete those notes first."
        + LOCAL_UNTIL_SYNCED_SUFFIX,
        annotations=_DESTRUCTIVE_HINT,
    )
    @_tool_guard
    async def delete_note_type(name: str, confirm: bool = False, ctx: Context = None) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = DeleteNoteTypeInput(name=name, confirm=confirm)
            res = await notetype_tools.delete_note_type(
                tool_sync_manager, tool_registry, username, parsed.name, parsed.confirm,
            )
            return res.model_dump()
        except Exception as e:
            return _tool_error_response(e)

    # 41. restore_note_type_to_stock
    @mcp.tool(
        description="Reset a modified note type to the stock defaults (fields, templates, and CSS "
        "are all replaced by the stock type's — notes keep values only where a stock field lines "
        "up, so content under mismatched stock fields can be lost). force_kind picks which stock "
        "type: 'basic', 'basic_and_reversed', 'basic_optional_reversed', 'basic_typing', 'cloze', "
        "or 'image_occlusion'; omit it to use the type's original stock kind. DESTRUCTIVE: "
        "requires confirm=true; a pre-restore-note-type-stock snapshot backup is taken first and "
        "the restore is aborted if it fails."
        + LOCAL_UNTIL_SYNCED_SUFFIX,
        annotations=_DESTRUCTIVE_HINT,
    )
    @_tool_guard
    async def restore_note_type_to_stock(
        name: str,
        force_kind: Optional[str] = None,
        confirm: bool = False,
        ctx: Context = None,
    ) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = RestoreNoteTypeToStockInput(name=name, force_kind=force_kind, confirm=confirm)
            res = await notetype_tools.restore_note_type_to_stock(
                tool_sync_manager, tool_registry, username,
                parsed.name, parsed.force_kind, parsed.confirm,
            )
            return res.model_dump()
        except Exception as e:
            return _tool_error_response(e)

    # 42. get_deck_config
    @mcp.tool(
        description="Show one deck's scheduling configuration (read-only): the full config dict "
        "(name, maxTaken, new/review daily limits, autoplay, timer, ...) as plain JSON. A deck's "
        "config is a preset that may be shared by several decks.",
        annotations=_READ_ONLY_HINT,
    )
    @_tool_guard
    async def get_deck_config(deck_id: int, ctx: Context = None) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = GetDeckConfigInput(deck_id=deck_id)
            return await deck_tools.get_deck_config(tool_registry, username, parsed.deck_id)
        except Exception as e:
            return _tool_error_response(e)

    # 43. update_deck_config
    @mcp.tool(
        description="Update a deck's scheduling configuration preset. The updates object accepts "
        "ONLY these keys: new_per_day (int 0-999), reviews_per_day (int 0-999), max_answer_secs "
        "(int 10-120), autoplay_audio (bool); anything else is rejected with the valid keys "
        "listed. NOTE: the config is a preset SHARED by every deck using it — decks pointing at "
        "the same preset change scheduling behavior together."
        + LOCAL_UNTIL_SYNCED_SUFFIX,
        annotations=_IDEMPOTENT_WRITE_HINT,
    )
    @_tool_guard
    async def update_deck_config(
        deck_id: int,
        updates: Dict[str, Any],
        ctx: Context = None,
    ) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            if not isinstance(updates, dict):
                raise ValueError("updates must be an object.")
            if "deck_id" in updates:
                raise ValueError(
                    f"updates must not contain 'deck_id'. Valid keys: {list(DECK_CONFIG_UPDATE_KEYS)}."
                )
            parsed = UpdateDeckConfigInput(deck_id=deck_id, **updates)
            res = await deck_tools.update_deck_config(
                tool_sync_manager, tool_registry, username, parsed.deck_id, parsed
            )
            return res.model_dump()
        except Exception as e:
            return _tool_error_response(e)

    # 44. set_card_flags
    @mcp.tool(
        description="Set the user flag of the selected cards (card_ids or query): flag 0 clears "
        "the flag, 1-4 are the classic red/orange/green/blue flags, 5-7 the extra user-renameable "
        "ones."
        + LOCAL_UNTIL_SYNCED_SUFFIX,
        annotations=_IDEMPOTENT_WRITE_HINT,
    )
    @_tool_guard
    async def set_card_flags(
        flag: int,
        card_ids: Optional[List[int]] = None,
        query: Optional[str] = None,
        ctx: Context = None,
    ) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = SetCardFlagsInput(flag=flag, card_ids=card_ids, query=query)
            res = await cards_tools.set_card_flags(
                tool_sync_manager, tool_registry, username,
                parsed.flag, parsed.card_ids, parsed.query,
            )
            return res.model_dump()
        except Exception as e:
            return _tool_error_response(e)

    # 45. bury_cards
    @mcp.tool(
        description="Bury the selected cards (card_ids or query): they leave the review queue and "
        "return automatically at the next day rollover, or earlier via unbury_cards."
        + LOCAL_UNTIL_SYNCED_SUFFIX,
        annotations=_IDEMPOTENT_WRITE_HINT,
    )
    @_tool_guard
    async def bury_cards(
        card_ids: Optional[List[int]] = None,
        query: Optional[str] = None,
        ctx: Context = None,
    ) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = BuryCardsInput(card_ids=card_ids, query=query)
            res = await cards_tools.bury_cards(
                tool_sync_manager, tool_registry, username, parsed.card_ids, parsed.query,
            )
            return res.model_dump()
        except Exception as e:
            return _tool_error_response(e)

    # 46. unbury_cards
    @mcp.tool(
        description="Unbury ONLY buried cards in the selection (card_ids or query); "
        "suspended cards remain untouched. The reported `unburied` count is the number "
        "of buried cards actually restored out of the selection, not the selection size."
        + LOCAL_UNTIL_SYNCED_SUFFIX,
        annotations=_IDEMPOTENT_WRITE_HINT,
    )
    @_tool_guard
    async def unbury_cards(
        card_ids: Optional[List[int]] = None,
        query: Optional[str] = None,
        ctx: Context = None,
    ) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = UnburyCardsInput(card_ids=card_ids, query=query)
            res = await cards_tools.unbury_cards(
                tool_sync_manager, tool_registry, username, parsed.card_ids, parsed.query,
            )
            return res.model_dump()
        except Exception as e:
            return _tool_error_response(e)

    # 47. reposition_new_cards
    @mcp.tool(
        description="Assign new queue positions to the selected cards (card_ids or query), "
        "renumbering them from start in steps of step. ONLY new cards are affected — review and "
        "learning cards in the selection are ignored by the scheduler. randomize assigns the "
        "positions in random order; shift_existing also shifts other new cards that occupy the "
        "target positions."
        + LOCAL_UNTIL_SYNCED_SUFFIX,
        annotations=_NON_DESTRUCTIVE_WRITE_HINT,
    )
    @_tool_guard
    async def reposition_new_cards(
        start: int,
        step: int,
        card_ids: Optional[List[int]] = None,
        query: Optional[str] = None,
        randomize: bool = False,
        shift_existing: bool = False,
        ctx: Context = None,
    ) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = RepositionNewCardsInput(
                start=start, step=step, card_ids=card_ids, query=query,
                randomize=randomize, shift_existing=shift_existing,
            )
            res = await cards_tools.reposition_new_cards(
                tool_sync_manager, tool_registry, username,
                parsed.start, parsed.step, parsed.card_ids, parsed.query,
                parsed.randomize, parsed.shift_existing,
            )
            return res.model_dump()
        except Exception as e:
            return _tool_error_response(e)

    # 48. list_tags
    @mcp.tool(
        description="List all distinct tags present in the Anki collection (sorted).",
        annotations=_READ_ONLY_HINT,
    )
    @_tool_guard
    async def list_tags(ctx: Context) -> Dict[str, Any]:
        username = _username_from_context(ctx)
        if username is None:
            return _unauthorized_tool_response()
        try:
            return await note_tools.list_tags(tool_registry, username)
        except Exception as e:
            return _tool_error_response(e)

    # 49. get_sync_status
    @mcp.tool(
        description="Report read-only sync status for the account (AnkiWeb credentials "
        "configured, pre-tool sync cooldown window, and maintenance mode).",
        annotations=_READ_ONLY_HINT,
    )
    @_tool_guard
    async def get_sync_status(ctx: Context) -> Dict[str, Any]:
        username = _username_from_context(ctx)
        if username is None:
            return _unauthorized_tool_response()
        try:
            return await sync_tools.get_sync_status(tool_sync_manager, username)
        except Exception as e:
            return _tool_error_response(e)

    # 50. delete_media_file
    @mcp.tool(
        description="Delete a media file from the collection (single-segment filename). "
        "DESTRUCTIVE: moves the file to trash/removes it permanently from the collection; "
        "requires confirm=true and creates a pre-delete-media snapshot first."
        + LOCAL_UNTIL_SYNCED_SUFFIX,
        annotations=_DESTRUCTIVE_HINT,
    )
    @_tool_guard
    async def delete_media_file(
        filename: str,
        confirm: bool = False,
        idempotency_key: Optional[str] = None,
        ctx: Context = None,
    ) -> Dict[str, Any]:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            return _unauthorized_tool_response()
        try:
            parsed = DeleteMediaInput(
                filename=filename, confirm=confirm, idempotency_key=idempotency_key
            )
            res = await media_tools.delete_media_file(
                tool_sync_manager,
                tool_registry,
                username,
                parsed.filename,
                parsed.confirm,
                parsed.idempotency_key,
            )
            return res.model_dump()
        except Exception as e:
            return _tool_error_response(e)

    # -- MCP Resources & Prompts ---------------------------------------------

    @mcp.resource(
        "anki://collection/{section}",
        name="collection_section",
        description="Read-only JSON view of an Anki collection section ('decks', 'note-types', or 'tags').",
        mime_type="application/json",
    )
    async def read_collection_section(section: str, ctx: Context = None) -> str:
        username = _username_from_context(ctx) if ctx is not None else None
        if username is None:
            raise ValueError("Unauthorized")
        section_norm = section.strip().lower()
        section_tool_map = {
            "decks": ("list_decks", deck_tools.list_decks),
            "note-types": ("list_note_types", note_tools.list_note_types),
            "tags": ("list_tags", note_tools.list_tags),
        }
        entry = section_tool_map.get(section_norm)
        if entry is None:
            raise ValueError(
                f"Unknown collection section {section!r}; expected 'decks', 'note-types', or 'tags'."
            )
        mapped_tool, reader_fn = entry
        blocked = _disabled_by(mapped_tool, username)
        if blocked is not None:
            layer, rule = blocked
            await tool_usage_log.record(
                username,
                mapped_tool,
                ok=False,
                duration_ms=0,
                error=f"refused resource {section_norm!r}: disabled by {layer} {rule!r}",
            )
            raise ValueError(
                f"Collection section '{section_norm}' is disabled because tool '{mapped_tool}' "
                f"matched {layer} '{rule}'."
            )
        started = time.monotonic()
        try:
            if _disabled_by("sync_collection", username) is None:
                await tool_sync_manager.sync_before_tool(username)
            payload = await reader_fn(tool_registry, username)
        except Exception as exc:
            await tool_usage_log.record(
                username,
                mapped_tool,
                ok=False,
                duration_ms=int((time.monotonic() - started) * 1000),
                error=redact_string(str(exc)),
            )
            raise
        await tool_usage_log.record(
            username,
            mapped_tool,
            ok=True,
            duration_ms=int((time.monotonic() - started) * 1000),
            error=None,
        )
        return json.dumps(payload, indent=2)

    @mcp.prompt(
        name="create_flashcards",
        description="Guide the assistant to inspect decks/note types and create high-quality flashcards.",
    )
    def prompt_create_flashcards(topic: str, deck: str = "Default", note_type: str = "Basic") -> str:
        return (
            f"Create well-structured Anki flashcards about {topic!r} in deck {deck!r} "
            f"using note type {note_type!r}.\n"
            "1. Call list_decks and list_note_types to verify target deck and exact field names.\n"
            "2. Search existing notes first with search_notes to avoid duplicates.\n"
            "3. Keep each card atomic (one concept per card) and pass an idempotency_key to add_notes."
        )

    @mcp.prompt(
        name="review_session",
        description="Start a guided review session using get_review_queue and answer_card.",
    )
    def prompt_review_session(deck: str = "Default", limit: int = 10) -> str:
        return (
            f"Run an interactive Anki review session for deck {deck!r} (up to {limit} cards).\n"
            "1. Call get_review_queue(deck=..., limit=...) to fetch due cards.\n"
            "2. Present each question cleanly without revealing the answer first.\n"
            "3. Wait for the user's recall attempt, reveal the answer, confirm rating "
            "(1=Again, 2=Hard, 3=Good, 4=Easy), and submit answer_card with elapsed_ms when known."
        )

    # Create Starlette app for streamable HTTP with reverse-proxy support
    from mcp.server.transport_security import TransportSecuritySettings

    def _build_transport_security() -> TransportSecuritySettings:
        allowed_hosts: List[str] = []
        allowed_origins: List[str] = []
        pub_url = (
            settings.public_base_url.strip()
            if custom_settings is not None
            else (settings.public_base_url.strip() or os.environ.get("PUBLIC_BASE_URL", "").strip())
        )
        if pub_url:
            parsed_pub = urlparse(pub_url)
            if parsed_pub.netloc:
                allowed_hosts.append(parsed_pub.netloc)
                if parsed_pub.hostname and parsed_pub.port is None:
                    allowed_hosts.append(f"{parsed_pub.hostname}:*")
            if parsed_pub.scheme and parsed_pub.netloc:
                allowed_origins.append(f"{parsed_pub.scheme}://{parsed_pub.netloc}")
        if settings.allowed_hosts:
            for item in settings.allowed_hosts.split(","):
                host_entry = item.strip()
                if host_entry and host_entry not in allowed_hosts:
                    allowed_hosts.append(host_entry)
                    if ":" not in host_entry and not host_entry.endswith("]"):
                        allowed_hosts.append(f"{host_entry}:*")
        if allowed_hosts or allowed_origins:
            return TransportSecuritySettings(
                enable_dns_rebinding_protection=True,
                allowed_hosts=allowed_hosts,
                allowed_origins=allowed_origins,
            )
        return TransportSecuritySettings(enable_dns_rebinding_protection=False)

    app = mcp.streamable_http_app(
        streamable_http_path=settings.mcp_path,
        stateless_http=False,
        max_sessions=settings.mcp_max_sessions,
        session_idle_timeout=settings.mcp_session_idle_timeout,
        max_request_body_size=settings.mcp_max_body_bytes,
        transport_security=_build_transport_security(),
    )

    # OAuth 2.1 store (claude.ai custom connectors): constructed once per app
    # before session_guard so both session ownership and AuthMiddleware share it.
    oauth_store = OAuthStore(os.path.join(settings.data_dir, "oauth_state.json"))

    # Session ownership + per-user fairness on top of the SDK's table
    # (audit F-04): binds every mcp-session-id to the (username, token_hash)
    # that created it, refuses cross-user reuse, and caps sessions per user.
    # Captured app-locally like portal_registry above; AuthMiddleware (added
    # below, OUTSIDE this guard) delegates the authenticated /mcp traffic to
    # it, and the portal/admin handlers drop sessions on credential changes.
    session_guard = BoundedSessionManager(
        session_manager=mcp.session_manager,
        user_store=user_store,
        mcp_path=settings.mcp_path,
        max_sessions=settings.mcp_max_sessions,
        oauth_store=oauth_store,
    )

    # Healthcheck endpoint (exempt from authentication)
    async def health_endpoint(request: Request) -> JSONResponse:
        # Real but CHEAP probes — this runs per healthcheck (Docker/K8s hit it
        # every few seconds), so no collection I/O and no temp files:
        #   (a) the users store must be readable: a corrupt/dead store breaks
        #       authentication for every account (list_users is an in-memory
        #       read under the store's lock);
        #   (b) the data dir must be writable: per-user collections, ledgers,
        #       and backups all live under it (os.access is the cheap,
        #       allocation-free probe; a missing dir reports not-writable).
        # Collections are served in-process by the registry, so there is no
        # remote AnkiConnect client to probe: anki_connected stays a compat key
        # that is always true.
        payload = {
            "status": "healthy",
            "service": "anki-mcp",
            "anki_connected": True,
            "maintenance_mode": tool_sync_manager.maintenance_mode,
            "auth_enabled": True,  # per-user token auth is unconditional now
        }
        problems: List[str] = []
        try:
            health_store.list_users()
        except Exception as e:
            logger.warning("Health probe: user store unavailable: %s", e)
            problems.append("user store unavailable")
        if not os.access(health_data_dir, os.W_OK):
            logger.warning("Health probe: data dir %r is missing or not writable", health_data_dir)
            problems.append("data directory not writable")
        elif app_settings.health_min_free_mb > 0:
            try:
                free_bytes = shutil.disk_usage(health_data_dir).free
                min_free_bytes = app_settings.health_min_free_mb * 1024 * 1024
                if free_bytes < min_free_bytes:
                    logger.warning(
                        "Health probe: low free space on %r (%d bytes < %d)",
                        health_data_dir,
                        free_bytes,
                        min_free_bytes,
                    )
                    problems.append("low disk space")
            except OSError as e:
                logger.warning("Health probe: disk usage check failed for %r: %s", health_data_dir, e)
                problems.append("disk usage unavailable")
        if problems:
            payload["status"] = "degraded"
            return JSONResponse(payload, status_code=503)
        return JSONResponse(payload, status_code=200)

    app.add_route("/health", health_endpoint, methods=["GET"])

    # -- Web authentication routes (session-cookie based) ---------------------
    store = user_store

    # Captured AFTER the possible custom_settings rebind above, so the portal
    # handlers below always use the registry this app owns — never a later
    # create_app()'s (same pattern as registry_to_close further down).
    portal_registry = collection_registry

    # Same capture pattern for the settings object: the handlers below must
    # sign/verify cookies and archive data dirs with THIS app's settings, so a
    # later create_app(custom_settings=...) rebind of the module global cannot
    # reach into already-serving apps.
    app_settings = settings

    def get_session_user(request: Request) -> Optional[User]:
        """Resolve the anki_session cookie to an account, or None.

        Signed-cookie validity alone is not enough: the named account must
        still exist (deleted users lose access immediately even with a valid
        stateless cookie; lookup goes through UserStore.get, not a list scan),
        and the cookie must postdate the account's session-revocation epoch:
        the MAC-covered issued-at stamp is compared against
        ``User.sessions_invalid_before`` (bumped by password resets), so a
        cookie captured before a reset is dead even while unexpired — closing
        the stale-session-to-token-mint chain. Cookies without a parseable
        issued-at stamp fail closed.
        """
        session_value = request.cookies.get(SESSION_COOKIE_NAME)
        if not session_value:
            return None
        username = verify_session(app_settings.session_secret, session_value)
        if username is None:
            return None
        issued_at = session_issued_before(session_value)
        if issued_at is None:
            return None  # legacy/malformed cookie: reject (fail closed)
        user = store.get(username)
        if user is None:
            return None
        # Audit F-01: the floor includes created_at (defense in depth), so a
        # username REUSED after deletion rejects cookies minted for the
        # previous account even if a legacy load left the epochs at 0.0.
        cutoff = max(float(user.created_at or 0.0), float(user.sessions_invalid_before or 0.0))
        if issued_at < cutoff:
            return None  # issued before the account existed or before a reset
        return user

    # Shared guards and flash plumbing for the session-cookie routes below.

    def _csrf_ok(session_value: Optional[str], form) -> bool:
        return verify_csrf(session_value or "", str(form.get("csrf_token", "")))

    def _require_session(request: Request) -> Tuple[Optional[User], Optional[Response]]:
        user = get_session_user(request)
        if user is None:
            return None, RedirectResponse("/login", status_code=303)
        return user, None

    def _require_admin(request: Request) -> Tuple[Optional[User], Optional[Response]]:
        user = get_session_user(request)
        if user is None:
            return None, RedirectResponse("/login", status_code=303)
        if user.role != "admin":
            return None, HTMLResponse(_forbidden_page(), status_code=403)
        return user, None

    _token_flash_store: Dict[str, Tuple[str, str, float]] = {}
    _MAX_TOKEN_FLASH_ENTRIES = 256

    def _is_secure_request(request: Optional[Request]) -> bool:
        return secure_cookies_enabled() or (
            request is not None and request.url.scheme == "https"
        )

    def _binding_hash(session_value: str) -> str:
        return hashlib.sha256((session_value or "").encode("utf-8")).hexdigest()

    def _peek_flash(request: Request) -> Optional[Tuple[str, str]]:
        binding = request.cookies.get(SESSION_COOKIE_NAME, "")
        candidates: List[str] = []
        raw_header = request.headers.get("cookie") or ""
        for part in raw_header.split(";"):
            name, sep, val = part.strip().partition("=")
            if sep and name.strip() == FLASH_COOKIE_NAME and val.strip():
                candidates.append(val.strip().strip('"'))
        if not candidates:
            single = request.cookies.get(FLASH_COOKIE_NAME)
            if single:
                candidates.append(single)
        for raw in candidates:
            parsed = verify_flash(app_settings.session_secret, raw, binding=binding)
            if parsed is None:
                continue
            kind, msg = parsed
            if kind == "token" and msg.startswith("ot:"):
                entry = _token_flash_store.pop(msg, None)
                if entry is None:
                    continue
                expected_hash, secret_message, expires_at = entry
                if time.time() >= expires_at or not hmac.compare_digest(
                    expected_hash, _binding_hash(binding)
                ):
                    continue
                return "token", secret_message
            return kind, msg
        return None

    def _clear_flash(response: Response, request: Optional[Request] = None) -> None:
        cookie_path = (request.url.path or "/") if request is not None else "/"
        is_secure = _is_secure_request(request)
        response.delete_cookie(
            FLASH_COOKIE_NAME, path=cookie_path, secure=is_secure
        )
        if cookie_path != "/":
            response.delete_cookie(
                FLASH_COOKIE_NAME, path="/", secure=is_secure
            )

    def _redirect_with_flash(
        url: str,
        message: str,
        kind: str = "info",
        *,
        request: Optional[Request] = None,
        session_binding: Optional[str] = None,
    ) -> RedirectResponse:
        binding = (
            session_binding
            if session_binding is not None
            else (request.cookies.get(SESSION_COOKIE_NAME, "") if request is not None else "")
        )
        cookie_message = message
        if kind == "token":
            now = time.time()
            for expired_key in [
                k for k, v in _token_flash_store.items() if v[2] <= now
            ]:
                _token_flash_store.pop(expired_key, None)
            while len(_token_flash_store) >= _MAX_TOKEN_FLASH_ENTRIES:
                _token_flash_store.pop(next(iter(_token_flash_store)), None)
            ref = "ot:" + secrets.token_urlsafe(16)
            _token_flash_store[ref] = (
                _binding_hash(binding),
                message,
                now + FLASH_TTL_SECONDS,
            )
            cookie_message = ref
        elif len(cookie_message) > MAX_FLASH_MESSAGE_CHARS:
            cookie_message = cookie_message[: MAX_FLASH_MESSAGE_CHARS - 1] + "…"
        cookie_path = url.split("?")[0] or "/"
        response = RedirectResponse(url, status_code=303)
        response.set_cookie(
            FLASH_COOKIE_NAME,
            issue_flash(app_settings.session_secret, cookie_message, kind, binding=binding),
            max_age=FLASH_TTL_SECONDS,
            path=cookie_path,
            httponly=True,
            samesite="strict",
            secure=_is_secure_request(request),
        )
        return response

    def _bad_request(message: str, back_href: str = "/admin", back_label: str = "Back to admin") -> HTMLResponse:
        return HTMLResponse(_message_page(message, back_href, back_label), status_code=400)

    _action_cooldowns: Dict[Tuple[str, str], float] = {}
    try:
        _action_cooldown_seconds = float(
            os.environ.get("PORTAL_ACTION_COOLDOWN_SECONDS", str(PORTAL_ACTION_COOLDOWN_SECONDS))
        )
    except ValueError:
        _action_cooldown_seconds = PORTAL_ACTION_COOLDOWN_SECONDS

    def _check_action_cooldown(username: str, action: str) -> Optional[int]:
        """Per-user cooldown for expensive portal actions (SEC-09)."""
        if _action_cooldown_seconds <= 0:
            return None
        now = time.monotonic()
        key = (username, action)
        last = _action_cooldowns.get(key)
        if last is not None and (now - last) < _action_cooldown_seconds:
            return max(1, math.ceil(_action_cooldown_seconds - (now - last)))
        _action_cooldowns[key] = now
        if len(_action_cooldowns) > 1024:
            cutoff = now - _action_cooldown_seconds
            for k in [k for k, ts in _action_cooldowns.items() if ts <= cutoff]:
                _action_cooldowns.pop(k, None)
        return None

    def _clear_action_cooldown(username: str, action: str) -> None:
        _action_cooldowns.pop((username, action), None)

    def _login_form_response(
        error: Optional[str] = None,
        status_code: int = 200,
        next_path: Optional[str] = None,
        *,
        request: Optional[Request] = None,
    ) -> HTMLResponse:
        """Render the login form together with a FRESH prelogin CSRF pair."""
        token = _issue_prelogin(app_settings.session_secret)
        response = HTMLResponse(
            _login_page(error, token, next_path),
            status_code=status_code,
            headers={"Cache-Control": "no-store"},
        )
        response.set_cookie(
            PRELOGIN_COOKIE_NAME,
            token,
            max_age=PRELOGIN_TTL_SECONDS,
            path="/login",
            httponly=True,
            samesite="strict",
            secure=_is_secure_request(request),
        )
        return response

    async def login_page(request: Request) -> Response:
        nxt = _safe_next(request.query_params.get("next"))
        if get_session_user(request) is not None:
            return RedirectResponse(nxt or "/", status_code=303)
        return _login_form_response(next_path=nxt, request=request)

    async def login_submit(request: Request) -> Response:
        # Body cap BEFORE the form parse on this unauthenticated route.
        form, too_large = await _read_bounded_form(request)
        if too_large is not None:
            return too_large
        nxt = _safe_next(form.get("next"))
        cookie_token = request.cookies.get(PRELOGIN_COOKIE_NAME, "")
        form_token = str(form.get(PRELOGIN_FIELD_NAME, ""))
        if (
            not form_token
            or not cookie_token
            or not hmac.compare_digest(form_token.encode("utf-8"), cookie_token.encode("utf-8"))
            or not _verify_prelogin(app_settings.session_secret, form_token)
        ):
            return HTMLResponse(
                _message_page("Invalid or missing CSRF token."), status_code=403
            )
        username = str(form.get("username", ""))
        password = str(form.get("password", ""))
        ip = request.client.host if request.client else ""
        if not app_rate_limiter.check(username, ip):
            logger.warning("Login rate-limited for %r from %s", username, ip)
            return HTMLResponse(
                _message_page("Too many failed attempts. Please try again later."),
                status_code=429,
            )
        valid = False
        if username:
            timed_out = True
            with anyio.move_on_after(10.0):
                async with login_verify_capacity:
                    timed_out = False
                    valid = await run_in_threadpool(store.verify_password, username, password)
            if timed_out:
                return HTMLResponse(
                    _message_page("Server is busy; please try again shortly."),
                    status_code=503,
                )
        if valid:
            app_rate_limiter.record_success(username, ip)
            response = RedirectResponse(nxt or "/", status_code=303)
            response.set_cookie(
                SESSION_COOKIE_NAME,
                issue_session(app_settings.session_secret, username),
                max_age=SESSION_TTL_SECONDS,
                path="/",
                httponly=True,
                samesite="lax",
                secure=_is_secure_request(request),
            )
            response.delete_cookie(
                PRELOGIN_COOKIE_NAME, path="/login", secure=_is_secure_request(request)
            )
            logger.info("Web session issued for %r from %s", username, ip)
            return response
        app_rate_limiter.record_failure(username, ip)
        return _login_form_response(
            "Invalid username or password.", status_code=401, next_path=nxt, request=request
        )

    async def index_page(request: Request) -> Response:
        user, err = _require_session(request)
        if err:
            return err
        session_value = request.cookies.get(SESSION_COOKIE_NAME, "")
        csrf_token = issue_csrf(session_value)
        flash = _peek_flash(request)
        token_mask = _mask_token(await run_in_threadpool(store.peek_token, user.username))
        show_all_backups = request.query_params.get("backups") == "all"
        # A stats failure must not take the whole portal down.
        stats: Optional[Dict[str, Any]] = None
        try:
            stats = await portal_registry.run(user.username, _collect_deck_stats)
        except Exception:
            logger.exception("Deck stats failed for %r", user.username)
        # Snapshot listing for Version history (cheap directory read); same
        # resilience posture as the stats above.
        backups: Optional[List[Dict[str, Any]]] = None
        try:
            backups = await run_in_threadpool(portal_registry.list_backups, user.username)
        except Exception:
            logger.exception("Backup listing failed for %r", user.username)
        grants: Optional[List[Dict[str, Any]]] = None
        try:
            min_grant_created = max(
                float(user.created_at or 0.0), float(user.tokens_invalid_before or 0.0)
            )
            grants = await run_in_threadpool(
                oauth_store.list_user_grants, user.username, min_created_at=min_grant_created
            )
        except Exception:
            logger.exception("OAuth grant listing failed for %r", user.username)
        # Audit F-13: the portal renders the flash cookie and CSRF-bound forms;
        # browsers and proxies must never cache it.
        response = HTMLResponse(
            _portal_page(
                user,
                csrf_token,
                flash,
                stats,
                backups,
                token_mask,
                grants=grants,
                show_all_backups=show_all_backups,
                mcp_path=app_settings.mcp_path,
            ),
            headers={"Cache-Control": "no-store"},
        )
        if request.cookies.get(FLASH_COOKIE_NAME):
            _clear_flash(response, request)  # consumed: render at most once
        return response

    async def static_css(request: Request) -> Response:
        return Response(
            _APP_CSS_BYTES,
            media_type="text/css; charset=utf-8",
            headers={"Cache-Control": "no-cache"},
        )

    async def static_js(request: Request) -> Response:
        return Response(
            _APP_JS_BYTES,
            media_type="application/javascript; charset=utf-8",
            headers={"Cache-Control": "no-cache"},
        )

    async def logout_submit(request: Request) -> Response:
        session_value = request.cookies.get(SESSION_COOKIE_NAME)
        user = get_session_user(request)
        if user is None or not session_value:
            return RedirectResponse("/login", status_code=303)
        # Body cap enforced at the parse itself: an unauthenticated caller is
        # redirected without a single body byte read, an authenticated one is
        # capped on the streamed bytes with file parts banned (audit F-05).
        form, too_large = await _read_bounded_form(request)
        if too_large is not None:
            return too_large
        if not verify_csrf(session_value, str(form.get("csrf_token", ""))):
            return HTMLResponse(
                _message_page("Invalid or missing CSRF token.", "/", "Back to portal"), status_code=403
            )
        response = RedirectResponse("/login", status_code=303)
        # Audit F-13: logout must revoke server-side, not just in this browser.
        # A stateless signed cookie cannot be un-sent: stamping the account's
        # session-revocation epoch (the same step a password reset takes) makes
        # every cookie issued before NOW — including one copied from this
        # browser — fail get_session_user immediately. Disk write goes to the
        # threadpool like every other UserStore mutation here.
        await run_in_threadpool(store.bump_sessions_invalid_before, user.username)
        is_sec = _is_secure_request(request)
        response.delete_cookie(SESSION_COOKIE_NAME, path="/", secure=is_sec)
        for flash_path in ("/", "/admin", "/portal/tools"):
            response.delete_cookie(FLASH_COOKIE_NAME, path=flash_path, secure=is_sec)
        response.delete_cookie(PRELOGIN_COOKIE_NAME, path="/login", secure=is_sec)
        logger.info("Web session ended for %r", user.username)
        return response

    # -- Portal actions (session required, CSRF-protected) --------------------

    async def portal_regenerate_token(request: Request) -> Response:
        user, err = _require_session(request)
        if err:
            return err
        session_value = request.cookies.get(SESSION_COOKIE_NAME, "")
        form, too_large = await _read_bounded_form(request)
        if too_large is not None:
            return too_large
        if not _csrf_ok(session_value, form):
            return HTMLResponse(_message_page("Invalid or missing CSRF token.", "/", "Back to portal"), status_code=403)
        try:
            raw_token = await run_in_threadpool(store.regenerate_token, user.username)
        except ValueError as e:
            # Account deleted mid-request; mirror the admin handlers' 400.
            return _bad_request(f"Could not regenerate token: {e}", back_href="/", back_label="Back to portal")
        # Drop OAuth grants/codes & /mcp transports created under the old token (#15).
        await run_in_threadpool(oauth_store.drop_user, user.username)
        await session_guard.drop_user_sessions(user.username)
        logger.info("Portal token regeneration for %r", user.username)
        # One-time reveal via server store + encrypted bound flash cookie.
        return _redirect_with_flash("/", raw_token, kind="token", request=request)

    async def portal_set_credentials(request: Request) -> Response:
        user, err = _require_session(request)
        if err:
            return err
        session_value = request.cookies.get(SESSION_COOKIE_NAME, "")
        form, too_large = await _read_bounded_form(request)
        if too_large is not None:
            return too_large
        if not _csrf_ok(session_value, form):
            return HTMLResponse(_message_page("Invalid or missing CSRF token.", "/", "Back to portal"), status_code=403)
        email = str(form.get("email", "")).strip()
        password = str(form.get("password", ""))
        if not email or not password:
            return _redirect_with_flash(
                "/", "Both AnkiWeb email and password are required.", kind="error", request=request
            )
        try:
            await run_in_threadpool(store.set_ankiweb_credentials, user.username, email, password)
        except ValueError as e:
            return _bad_request(f"Could not save credentials: {e}", back_href="/", back_label="Back to portal")
        tool_sync_manager.invalidate_pretool_ttl(user.username)
        await session_guard.drop_user_sessions(user.username)
        logger.info("Portal AnkiWeb credentials update for %r", user.username)
        return _redirect_with_flash("/", "AnkiWeb credentials saved.", kind="success", request=request)

    async def portal_disconnect_credentials(request: Request) -> Response:
        user, err = _require_session(request)
        if err:
            return err
        session_value = request.cookies.get(SESSION_COOKIE_NAME, "")
        form, too_large = await _read_bounded_form(request)
        if too_large is not None:
            return too_large
        if not _csrf_ok(session_value, form):
            return HTMLResponse(_message_page("Invalid or missing CSRF token.", "/", "Back to portal"), status_code=403)
        try:
            await run_in_threadpool(store.clear_ankiweb_credentials, user.username)
        except ValueError as e:
            return _bad_request(f"Could not remove credentials: {e}", back_href="/", back_label="Back to portal")
        tool_sync_manager.invalidate_pretool_ttl(user.username)
        logger.info("Portal AnkiWeb credentials removed for %r", user.username)
        return _redirect_with_flash("/", "AnkiWeb credentials removed.", kind="success", request=request)

    async def portal_test_credentials(request: Request) -> Response:
        user, err = _require_session(request)
        if err:
            return err
        session_value = request.cookies.get(SESSION_COOKIE_NAME, "")
        form, too_large = await _read_bounded_form(request)
        if too_large is not None:
            return too_large
        if not _csrf_ok(session_value, form):
            return HTMLResponse(_message_page("Invalid or missing CSRF token.", "/", "Back to portal"), status_code=403)
        if tool_sync_manager.maintenance_mode:
            return _redirect_with_flash(
                "/", "Worker is currently in maintenance mode; checks are paused.", kind="error", request=request
            )
        if not user.ankiweb_email or not user.ankiweb_password:
            return _redirect_with_flash(
                "/",
                "AnkiWeb credentials are not set — save them before testing.",
                kind="error",
                request=request,
            )
        wait_s = _check_action_cooldown(user.username, "test_credentials")
        if wait_s is not None:
            return _redirect_with_flash(
                "/",
                f"Please wait {wait_s}s before testing AnkiWeb credentials again.",
                kind="error",
                request=request,
            )
        try:
            await portal_registry.run(
                user.username,
                lambda col: col.sync_login(user.ankiweb_email, user.ankiweb_password, None),
            )
        except Exception as e:
            logger.warning("Portal AnkiWeb credential check failed for %r: %s", user.username, e)
            return _redirect_with_flash(
                "/",
                f"AnkiWeb login check failed: {redact_string(str(e))}",
                kind="error",
                request=request,
            )
        logger.info("Portal AnkiWeb credential check succeeded for %r", user.username)
        return _redirect_with_flash("/", "AnkiWeb login check succeeded.", kind="success", request=request)

    async def portal_change_password(request: Request) -> Response:
        user, err = _require_session(request)
        if err:
            return err
        session_value = request.cookies.get(SESSION_COOKIE_NAME, "")
        form, too_large = await _read_bounded_form(request)
        if too_large is not None:
            return too_large
        if not _csrf_ok(session_value, form):
            return HTMLResponse(_message_page("Invalid or missing CSRF token.", "/", "Back to portal"), status_code=403)
        current_password = str(form.get("current_password", ""))
        new_password = str(form.get("new_password", ""))
        confirm_password = str(form.get("confirm_password", ""))
        if not current_password or not new_password:
            return _redirect_with_flash(
                "/", "Current and new password are required.", kind="error", request=request
            )
        if not new_password.strip() or len(new_password) < MIN_PASSWORD_LENGTH:
            return _redirect_with_flash(
                "/",
                f"New password must be at least {MIN_PASSWORD_LENGTH} characters and not whitespace-only.",
                kind="error",
                request=request,
            )
        if new_password != confirm_password:
            return _redirect_with_flash(
                "/", "New passwords do not match.", kind="error", request=request
            )
        ip = request.client.host if request.client else ""
        if not app_rate_limiter.check(user.username, ip):
            logger.warning("Portal change-password rate-limited for %r from %s", user.username, ip)
            return HTMLResponse(
                _message_page("Too many failed attempts. Please try again later.", "/", "Back to portal"),
                status_code=429,
            )
        valid = False
        timed_out = True
        with anyio.move_on_after(10.0):
            async with login_verify_capacity:
                timed_out = False
                valid = await run_in_threadpool(store.verify_password, user.username, current_password)
        if timed_out:
            return HTMLResponse(
                _message_page("Server is busy; please try again shortly.", "/", "Back to portal"),
                status_code=503,
            )
        if not valid:
            app_rate_limiter.record_failure(user.username, ip)
            return _redirect_with_flash(
                "/", "Current password is incorrect.", kind="error", request=request
            )
        app_rate_limiter.record_success(user.username, ip)
        try:
            await run_in_threadpool(store.set_password, user.username, new_password)
        except ValueError as e:
            return _redirect_with_flash("/", f"Could not update password: {e}", kind="error", request=request)
        await run_in_threadpool(oauth_store.drop_user, user.username)
        await session_guard.drop_user_sessions(user.username)
        logger.info("Portal password changed for %r", user.username)
        new_session_value = issue_session(app_settings.session_secret, user.username)
        response = _redirect_with_flash(
            "/",
            "Password updated. Earlier sessions and connected OAuth apps were signed out.",
            kind="success",
            request=request,
            session_binding=new_session_value,
        )
        response.set_cookie(
            SESSION_COOKIE_NAME,
            new_session_value,
            max_age=SESSION_TTL_SECONDS,
            path="/",
            httponly=True,
            samesite="lax",
            secure=_is_secure_request(request),
        )
        return response

    async def portal_revoke_oauth(request: Request) -> Response:
        user, err = _require_session(request)
        if err:
            return err
        session_value = request.cookies.get(SESSION_COOKIE_NAME, "")
        form, too_large = await _read_bounded_form(request)
        if too_large is not None:
            return too_large
        if not _csrf_ok(session_value, form):
            return HTMLResponse(_message_page("Invalid or missing CSRF token.", "/", "Back to portal"), status_code=403)
        grant_id = str(form.get("grant_id", "")).strip()
        if not grant_id:
            return _redirect_with_flash("/", "Missing OAuth grant ID.", kind="error", request=request)
        revoked = await run_in_threadpool(oauth_store.revoke_grant, user.username, grant_id)
        await session_guard.drop_user_sessions(user.username)
        if not revoked:
            return _redirect_with_flash("/", "OAuth client grant not found.", kind="error", request=request)
        logger.info("Portal revoked OAuth grant %r for %r", grant_id, user.username)
        return _redirect_with_flash("/", "OAuth client access revoked.", kind="success", request=request)

    async def portal_sync_now(request: Request) -> Response:
        user, err = _require_session(request)
        if err:
            return err
        session_value = request.cookies.get(SESSION_COOKIE_NAME, "")
        form, too_large = await _read_bounded_form(request)
        if too_large is not None:
            return too_large
        if not _csrf_ok(session_value, form):
            return HTMLResponse(_message_page("Invalid or missing CSRF token.", "/", "Back to portal"), status_code=403)
        if tool_sync_manager.maintenance_mode:
            return _redirect_with_flash(
                "/",
                "Worker is currently in maintenance mode; writes are paused.",
                kind="error",
                request=request,
            )
        if not user.ankiweb_email or not user.ankiweb_password:
            return _redirect_with_flash(
                "/",
                "AnkiWeb credentials are not set — save them below before syncing.",
                kind="error",
                request=request,
            )
        full_sync_direction = str(form.get("full_sync_direction", "")).strip()
        if full_sync_direction not in ("", "upload", "download"):
            return _bad_request(
                "Could not sync: full_sync_direction must be 'upload' or 'download'.",
                back_href="/",
                back_label="Back to portal",
            )
        wait_s = _check_action_cooldown(user.username, "sync")
        if wait_s is not None:
            return _redirect_with_flash(
                "/",
                f"Please wait {wait_s}s before syncing again.",
                kind="error",
                request=request,
            )
        try:
            result = await portal_registry.sync_user(
                user.username,
                user.ankiweb_email,
                user.ankiweb_password,
                full_sync_direction=full_sync_direction or None,
                acquire_timeout=EXPLICIT_SYNC_ACQUIRE_TIMEOUT_SECONDS,
            )
        except ValueError as e:
            # Account deleted mid-request; mirror the admin handlers' 400.
            return _bad_request(f"Could not sync: {e}", back_href="/", back_label="Back to portal")
        if result.get("full_sync_required"):
            # Allow immediate follow-up submission once the user picks upload/download.
            _clear_action_cooldown(user.username, "sync")
        if result.get("success"):
            # Audit F-08: this portal sync just reconciled local and AnkiWeb —
            # stamp the pre-tool cooldown so the next tool call does not pay a
            # redundant sync within the TTL window.
            tool_sync_manager.record_explicit_sync(user.username)
        logger.info(
            "Portal sync for %r: success=%s%s",
            user.username,
            result.get("success"),
            f", direction={full_sync_direction!r}" if full_sync_direction else "",
        )
        return HTMLResponse(
            _sync_result_page(result, issue_csrf(session_value), user=user),
            headers={"Cache-Control": "no-store"},
        )

    # -- Portal version history (snapshots): create / confirm / restore / ------
    #    download. Session-authenticated like every portal route; every POST is
    #    CSRF-verified, and every filename is validated by exact string
    #    membership against the acting user's OWN list_backups() output before
    #    it may address a file — unknown names, other users' snapshots and
    #    traversal strings all fail the same way (400).

    async def _backup_entry(username: str, filename: str) -> Optional[Dict[str, Any]]:
        """The user's list_backups record whose filename equals ``filename``.

        The membership check IS the access control: ``filename`` never
        reaches the filesystem on its own, so it cannot traverse, and a
        snapshot belonging to a different account is simply not in this
        user's listing. Returns None for anything else.
        """
        if not isinstance(filename, str) or not filename:
            return None
        entries = await run_in_threadpool(portal_registry.list_backups, username)
        for entry in entries:
            if entry["filename"] == filename:
                return entry
        return None

    async def portal_backup_create(request: Request) -> Response:
        user, err = _require_session(request)
        if err:
            return err
        session_value = request.cookies.get(SESSION_COOKIE_NAME, "")
        form, too_large = await _read_bounded_form(request)
        if too_large is not None:
            return too_large
        if not _csrf_ok(session_value, form):
            return HTMLResponse(_message_page("Invalid or missing CSRF token.", "/", "Back to portal"), status_code=403)
        # Maintenance gate AFTER body cap + CSRF (#29).
        if tool_sync_manager.maintenance_mode:
            return _redirect_with_flash(
                "/",
                "Worker is currently in maintenance mode; writes are paused.",
                kind="error",
                request=request,
            )
        wait_s = _check_action_cooldown(user.username, "backup_create")
        if wait_s is not None:
            return _redirect_with_flash(
                "/",
                f"Please wait {wait_s}s before creating another snapshot.",
                kind="error",
                request=request,
            )
        try:
            filename = await portal_registry.backup_user(user.username, "manual")
        except Exception as e:
            logger.error("Portal manual backup failed for %r: %s", user.username, e)
            return _redirect_with_flash(
                "/", f"Backup failed: {redact_string(str(e))}", kind="error", request=request
            )
        logger.info("Portal manual backup for %r: %r", user.username, filename)
        return _redirect_with_flash("/", f"Snapshot created: {filename}.", kind="success", request=request)

    async def portal_backup_confirm(request: Request) -> Response:
        user, err = _require_session(request)
        if err:
            return err
        filename = request.query_params.get("file", "")
        entry = await _backup_entry(user.username, filename)
        if entry is None:
            return _bad_request(
                f"Unknown snapshot {filename!r}.", back_href="/", back_label="Back to portal"
            )
        session_value = request.cookies.get(SESSION_COOKIE_NAME, "")
        csrf_token = issue_csrf(session_value)
        return HTMLResponse(
            _backup_confirm_page(user, csrf_token, entry),
            headers={"Cache-Control": "no-store"},
        )

    async def portal_backup_restore(request: Request) -> Response:
        user, err = _require_session(request)
        if err:
            return err
        session_value = request.cookies.get(SESSION_COOKIE_NAME, "")
        form, too_large = await _read_bounded_form(request)
        if too_large is not None:
            return too_large
        if not _csrf_ok(session_value, form):
            return HTMLResponse(_message_page("Invalid or missing CSRF token.", "/", "Back to portal"), status_code=403)
        # Maintenance gate AFTER body cap + CSRF (#29).
        if tool_sync_manager.maintenance_mode:
            return _redirect_with_flash(
                "/",
                "Worker is currently in maintenance mode; writes are paused.",
                kind="error",
                request=request,
            )
        filename = str(form.get("file", ""))
        if await _backup_entry(user.username, filename) is None:
            return _bad_request(
                f"Unknown snapshot {filename!r}.", back_href="/", back_label="Back to portal"
            )
        try:
            result = await tool_sync_manager.restore_backup(user.username, filename)
        except Exception as e:
            logger.error("Portal restore failed for %r from %r: %s", user.username, filename, e)
            return _redirect_with_flash(
                "/", f"Restore failed: {redact_string(str(e))}", kind="error", request=request
            )
        tool_sync_manager.invalidate_pretool_ttl(user.username)
        snapshot = str(result.get("pre_restore_snapshot", ""))
        logger.info(
            "Portal restore for %r from %r (pre-restore snapshot: %r)",
            user.username,
            filename,
            snapshot,
        )
        return _redirect_with_flash(
            "/",
            f"Collection restored from {filename}. The replaced state was kept as "
            f"snapshot {snapshot}. The next AnkiWeb sync reconciles the differences "
            "— review the changes before syncing.",
            kind="success",
            request=request,
        )

    async def portal_backup_download(request: Request) -> Response:
        user, err = _require_session(request)
        if err:
            return err
        filename = request.query_params.get("file", "")
        if await _backup_entry(user.username, filename) is None:
            return _bad_request(
                f"Unknown snapshot {filename!r}.", back_href="/", back_label="Back to portal"
            )
        try:
            path = await run_in_threadpool(portal_registry.backup_path, user.username, filename)
        except ValueError as e:
            return _bad_request(str(e), back_href="/", back_label="Back to portal")
        if os.path.islink(path):
            return _bad_request(
                f"Refusing symlink snapshot {filename!r}.",
                back_href="/",
                back_label="Back to portal",
            )
        return FileResponse(
            path,
            filename=filename,
            media_type="application/zip",
            headers={"Cache-Control": "no-store"},
        )

    # -- Admin console (session + admin role, CSRF-protected) ------------------

    async def admin_page(request: Request) -> Response:
        user, err = _require_admin(request)
        if err:
            return err
        session_value = request.cookies.get(SESSION_COOKIE_NAME, "")
        csrf_token = issue_csrf(session_value)
        flash = _peek_flash(request)
        accounts = await run_in_threadpool(store.list_users)
        global_patterns = tool_policy_store.get_patterns()
        response = HTMLResponse(
            _admin_page(
                user,
                csrf_token,
                flash,
                accounts,
                global_patterns,
                maintenance_mode=tool_sync_manager.maintenance_mode,
                active_sessions=session_guard.active_session_count(),
                policy_corrupt=tool_policy_store.is_corrupt(),
            ),
            headers={"Cache-Control": "no-store"},
        )
        if request.cookies.get(FLASH_COOKIE_NAME):
            _clear_flash(response, request)  # consumed: render at most once
        return response

    async def admin_maintenance(request: Request) -> Response:
        admin, err = _require_admin(request)
        if err:
            return err
        session_value = request.cookies.get(SESSION_COOKIE_NAME, "")
        form, too_large = await _read_bounded_form(request)
        if too_large is not None:
            return too_large
        if not _csrf_ok(session_value, form):
            return HTMLResponse(_message_page("Invalid or missing CSRF token.", "/admin", "Back to admin"), status_code=403)
        enabled = str(form.get("enabled", "")).strip().lower() in ("1", "true", "on", "yes")
        tool_sync_manager.set_maintenance_mode(enabled)
        logger.info("Admin %r set maintenance_mode=%s", admin.username, enabled)
        notice = (
            "Maintenance mode enabled — writes and syncs are paused."
            if enabled
            else "Maintenance mode disabled — normal writes resumed."
        )
        return _redirect_with_flash("/admin", notice, kind="success", request=request)

    async def admin_create_user(request: Request) -> Response:
        admin, err = _require_admin(request)
        if err:
            return err
        session_value = request.cookies.get(SESSION_COOKIE_NAME, "")
        form, too_large = await _read_bounded_form(request)
        if too_large is not None:
            return too_large
        if not _csrf_ok(session_value, form):
            return HTMLResponse(_message_page("Invalid or missing CSRF token.", "/admin", "Back to admin"), status_code=403)
        username = str(form.get("username", "")).strip()
        password = str(form.get("password", ""))
        role = str(form.get("role", "user"))
        if not password:
            return _bad_request("Password must not be empty.")
        if not password.strip() or len(password) < MIN_PASSWORD_LENGTH:
            return _bad_request(
                f"Password must be at least {MIN_PASSWORD_LENGTH} characters and not whitespace-only."
            )
        try:
            _new_user, raw_token = await run_in_threadpool(store.create_user, username, password, role)
        except ValueError as e:
            return _bad_request(f"Could not create user: {e}")
        logger.info("Admin %r created account %r", admin.username, username)
        return _redirect_with_flash("/admin", f"{username}\n{raw_token}", kind="token", request=request)

    async def admin_reset_password(request: Request) -> Response:
        admin, err = _require_admin(request)
        if err:
            return err
        session_value = request.cookies.get(SESSION_COOKIE_NAME, "")
        form, too_large = await _read_bounded_form(request)
        if too_large is not None:
            return too_large
        if not _csrf_ok(session_value, form):
            return HTMLResponse(_message_page("Invalid or missing CSRF token.", "/admin", "Back to admin"), status_code=403)
        username = str(form.get("username", "")).strip()
        new_password = str(form.get("new_password", ""))
        if not new_password:
            return _bad_request("New password must not be empty.")
        if not new_password.strip() or len(new_password) < MIN_PASSWORD_LENGTH:
            return _bad_request(
                f"New password must be at least {MIN_PASSWORD_LENGTH} characters and not whitespace-only."
            )
        try:
            await run_in_threadpool(store.set_password, username, new_password)
        except ValueError as e:
            return _bad_request(f"Could not reset password: {e}")
        await run_in_threadpool(oauth_store.drop_user, username)
        await session_guard.drop_user_sessions(username)
        logger.info("Admin %r reset password of %r", admin.username, username)
        return _redirect_with_flash("/admin", f"Password updated for {username}.", kind="success", request=request)

    async def admin_regenerate_token(request: Request) -> Response:
        admin, err = _require_admin(request)
        if err:
            return err
        session_value = request.cookies.get(SESSION_COOKIE_NAME, "")
        form, too_large = await _read_bounded_form(request)
        if too_large is not None:
            return too_large
        if not _csrf_ok(session_value, form):
            return HTMLResponse(_message_page("Invalid or missing CSRF token.", "/admin", "Back to admin"), status_code=403)
        username = str(form.get("username", "")).strip()
        try:
            raw_token = await run_in_threadpool(store.regenerate_token, username)
        except ValueError as e:
            return _bad_request(f"Could not regenerate token: {e}")
        await run_in_threadpool(oauth_store.drop_user, username)
        await session_guard.drop_user_sessions(username)
        logger.info("Admin %r regenerated token of %r", admin.username, username)
        return _redirect_with_flash("/admin", f"{username}\n{raw_token}", kind="token", request=request)

    async def admin_set_role(request: Request) -> Response:
        admin, err = _require_admin(request)
        if err:
            return err
        session_value = request.cookies.get(SESSION_COOKIE_NAME, "")
        form, too_large = await _read_bounded_form(request)
        if too_large is not None:
            return too_large
        if not _csrf_ok(session_value, form):
            return HTMLResponse(_message_page("Invalid or missing CSRF token.", "/admin", "Back to admin"), status_code=403)
        username = str(form.get("username", "")).strip()
        role = str(form.get("role", ""))
        target = store.get(username)
        if (
            target is not None
            and target.role == "admin"
            and role != "admin"
            and sum(1 for u in store.list_users() if u.role == "admin") <= 1
        ):
            return _bad_request(
                f"Cannot demote {username}: it is the last admin account. "
                "Promote another account to admin first."
            )
        try:
            await run_in_threadpool(store.set_role, username, role)
        except ValueError as e:
            return _bad_request(f"Could not set role: {e}")
        logger.info("Admin %r set role of %r to %r", admin.username, username, role)
        return _redirect_with_flash("/admin", f"Role of {username} set to {role}.", kind="success", request=request)

    async def admin_delete_user(request: Request) -> Response:
        admin, err = _require_admin(request)
        if err:
            return err
        session_value = request.cookies.get(SESSION_COOKIE_NAME, "")
        form, too_large = await _read_bounded_form(request)
        if too_large is not None:
            return too_large
        if not _csrf_ok(session_value, form):
            return HTMLResponse(_message_page("Invalid or missing CSRF token.", "/admin", "Back to admin"), status_code=403)
        username = str(form.get("username", "")).strip()
        confirm = str(form.get("confirm_username", "")).strip()
        if not username or confirm != username:
            return _bad_request(
                "Deletion not confirmed: type the account's username exactly to confirm."
            )
        target = store.get(username)
        if target is None:
            return _bad_request(f"Unknown user: {username}")
        if target.role == "admin" and sum(1 for u in store.list_users() if u.role == "admin") <= 1:
            return _bad_request(
                f"Cannot delete {username}: it is the last admin account. "
                "Promote another account to admin first."
            )
        # 1. Atomically remove the account record FIRST (#6): if the last-admin
        # guard or store write fails, no data directory or session state has
        # been disrupted.
        try:
            await run_in_threadpool(store.delete_user, username)
        except ValueError as e:
            return _bad_request(str(e))
        # 2. Tear down in-memory/live serving state in isolated steps so one
        # failure cannot prevent subsequent cleanup.
        try:
            await portal_registry.drop_user(username)
        except Exception:
            logger.exception("Failed dropping collection registry state for deleted user %r", username)
        try:
            await session_guard.drop_user_sessions(username)
        except Exception:
            logger.exception("Failed dropping MCP sessions for deleted user %r", username)
        try:
            await run_in_threadpool(oauth_store.drop_user, username)
        except Exception:
            logger.exception("Failed dropping OAuth state for deleted user %r", username)
        try:
            tool_usage_log.drop_user(username)
        except Exception:
            logger.exception("Failed dropping tool usage log for deleted user %r", username)
        try:
            await tool_sync_manager.drop_user(username)
        except Exception:
            logger.exception("Failed dropping sync manager state for deleted user %r", username)
        # 3. Archive users/<username> and ledgers/<username> LAST, after handles
        # and sessions are closed.
        archive_path: Optional[str] = None
        try:
            archive_path = await run_in_threadpool(
                _archive_user_data, app_settings.data_dir, username
            )
        except (OSError, ValueError) as e:
            logger.error("Failed to archive data directory for deleted user %r: %s", username, e)
        try:
            ledger_archive = await run_in_threadpool(
                _archive_ledger_dir, app_settings.data_dir, username, archive_path
            )
        except (OSError, ValueError) as e:
            logger.error("Failed to archive ledger directory for %r: %s", username, e)
            ledger_archive = None
        logger.info(
            "Admin %r deleted account %r (data archived at %s, ledger archived at %s)",
            admin.username,
            username,
            archive_path or "no data directory",
            ledger_archive or "no ledger directory",
        )
        notice = f"Deleted {username}." + (" Data directory moved to deleted/." if archive_path else "")
        return _redirect_with_flash("/admin", notice, kind="success", request=request)

    # -- Portal Tools page + tool-disable rules (session, CSRF-protected) ----

    async def tools_page(request: Request) -> Response:
        user, err = _require_session(request)
        if err:
            return err
        session_value = request.cookies.get(SESSION_COOKIE_NAME, "")
        csrf_token = issue_csrf(session_value)
        flash = _peek_flash(request)
        usage = await tool_usage_log.recent(user.username, 50)
        global_patterns = tool_policy_store.get_patterns()
        response = HTMLResponse(
            _tools_page(user, csrf_token, flash, usage, global_patterns),
            headers={"Cache-Control": "no-store"},
        )
        if request.cookies.get(FLASH_COOKIE_NAME):
            _clear_flash(response, request)  # consumed: render at most once
        return response

    async def portal_tools_disabled(request: Request) -> Response:
        user, err = _require_session(request)
        if err:
            return err
        session_value = request.cookies.get(SESSION_COOKIE_NAME, "")
        form, too_large = await _read_bounded_form(request)
        if too_large is not None:
            return too_large
        if not _csrf_ok(session_value, form):
            return HTMLResponse(_message_page("Invalid or missing CSRF token.", "/portal/tools", "Back to tools"), status_code=403)
        try:
            patterns = parse_pattern_text(str(form.get("patterns", "")))
        except ValueError as e:
            return _redirect_with_flash(
                "/portal/tools", f"Rule rejected: {e}", kind="error", request=request
            )
        try:
            await run_in_threadpool(store.set_disabled_tool_patterns, user.username, patterns)
        except ValueError as e:
            return _redirect_with_flash("/portal/tools", f"Could not save rules: {e}", kind="error", request=request)
        logger.info(
            "Portal tool rules updated for %r: %d pattern(s)", user.username, len(patterns)
        )
        return _redirect_with_flash(
            "/portal/tools", f"Saved {len(patterns)} tool rule(s).", kind="success", request=request
        )

    async def admin_tool_rules(request: Request) -> Response:
        admin, err = _require_admin(request)
        if err:
            return err
        session_value = request.cookies.get(SESSION_COOKIE_NAME, "")
        form, too_large = await _read_bounded_form(request)
        if too_large is not None:
            return too_large
        if not _csrf_ok(session_value, form):
            return HTMLResponse(_message_page("Invalid or missing CSRF token.", "/admin", "Back to admin"), status_code=403)
        try:
            patterns = parse_pattern_text(str(form.get("patterns", "")))
        except ValueError as e:
            return _bad_request(f"Rule rejected: {e}")
        await run_in_threadpool(tool_policy_store.set_patterns, patterns)
        logger.info("Admin %r set %d global tool rule(s)", admin.username, len(patterns))
        return _redirect_with_flash(
            "/admin", f"Saved {len(patterns)} global tool rule(s).", kind="success", request=request
        )

    app.add_route("/static/app.css", static_css, methods=["GET"])
    app.add_route("/static/app.js", static_js, methods=["GET"])
    app.add_route("/login", login_page, methods=["GET"])
    app.add_route("/login", login_submit, methods=["POST"])
    app.add_route("/", index_page, methods=["GET"])
    app.add_route("/logout", logout_submit, methods=["POST"])
    app.add_route("/portal/password", portal_change_password, methods=["POST"])
    app.add_route("/portal/regenerate-token", portal_regenerate_token, methods=["POST"])
    app.add_route("/portal/credentials", portal_set_credentials, methods=["POST"])
    app.add_route("/portal/credentials/disconnect", portal_disconnect_credentials, methods=["POST"])
    app.add_route("/portal/credentials/test", portal_test_credentials, methods=["POST"])
    app.add_route("/portal/oauth/revoke", portal_revoke_oauth, methods=["POST"])
    app.add_route("/portal/sync", portal_sync_now, methods=["POST"])
    app.add_route("/portal/backup/create", portal_backup_create, methods=["POST"])
    app.add_route("/portal/backup/confirm", portal_backup_confirm, methods=["GET"])
    app.add_route("/portal/backup/restore", portal_backup_restore, methods=["POST"])
    app.add_route("/portal/backup/download", portal_backup_download, methods=["GET"])
    app.add_route("/admin", admin_page, methods=["GET"])
    app.add_route("/admin/maintenance", admin_maintenance, methods=["POST"])
    app.add_route("/admin/create-user", admin_create_user, methods=["POST"])
    app.add_route("/admin/reset-password", admin_reset_password, methods=["POST"])
    app.add_route("/admin/regenerate-token", admin_regenerate_token, methods=["POST"])
    app.add_route("/admin/set-role", admin_set_role, methods=["POST"])
    app.add_route("/admin/delete-user", admin_delete_user, methods=["POST"])
    app.add_route("/admin/tool-rules", admin_tool_rules, methods=["POST"])
    app.add_route("/portal/tools", tools_page, methods=["GET"])
    app.add_route("/portal/tools/disabled", portal_tools_disabled, methods=["POST"])

    # -- OAuth 2.1 authorization server (claude.ai custom connectors) ---------
    # Discovery, dynamic client registration, the consent-gated authorize
    # flow, and the token endpoint live in src/oauth.py (store constructed
    # above alongside session_guard).
    add_oauth_routes(app, oauth_store, user_store, app_settings)

    # Per-user token auth for the MCP surface; the web routes above are in the
    # middleware's explicit exempt allowlist (they carry their own session-
    # cookie authentication) along with /health and OPTIONS. The middleware
    # hands authenticated /mcp requests to the session guard (F-04), so it is
    # constructed AFTER authentication — the guard reads the authenticated
    # username off request.state — and registered here via closure capture.
    app.add_middleware(
        AuthMiddleware,
        store=store,
        settings=settings,
        session_guard=session_guard,
        oauth_store=oauth_store,
    )

    # Baseline security headers on every response (audit F-13). Registered
    # AFTER AuthMiddleware so it sits OUTSIDE it in the stack (the last
    # add_middleware is outermost) — AuthMiddleware's own 401/WWW-Authenticate
    # responses must get the headers too. Set-if-absent: handlers can override.
    if app_settings.allowed_hosts:
        trusted_hosts: List[str] = []
        for item in app_settings.allowed_hosts.split(","):
            host_entry = item.strip()
            if not host_entry:
                continue
            if host_entry.startswith("["):
                host_only = host_entry.split("]", 1)[0] + "]"
            elif ":" in host_entry:
                host_only = host_entry.rsplit(":", 1)[0]
            else:
                host_only = host_entry
            if host_only and host_only not in trusted_hosts:
                trusted_hosts.append(host_only)
        if trusted_hosts:
            # Always keep loopback hosts allowed so in-container /health probes
            # (http://127.0.0.1:8000/health) succeed when ALLOWED_HOSTS is set.
            for loopback in ("127.0.0.1", "localhost", "[::1]"):
                if loopback not in trusted_hosts:
                    trusted_hosts.append(loopback)
            app.add_middleware(
                TrustedHostMiddleware,
                allowed_hosts=trusted_hosts,
                www_redirect=False,
            )

    app.add_middleware(SecurityHeadersMiddleware)

    # Introspection handles for tests/ops: the registry and store THIS app owns.
    app.state.anki_registry = collection_registry
    app.state.anki_store = store
    app.state.anki_oauth_store = oauth_store
    app.state.anki_sync_manager = sync_manager
    app.state.anki_session_guard = session_guard
    app.state.anki_tool_policy = tool_policy_store
    app.state.anki_tool_usage = tool_usage_log
    app.state.anki_rate_limiter = app_rate_limiter  # audit F-14: per-app limiter
    app.state.anki_action_cooldowns = _action_cooldowns

    # Per-user collection lifecycle (Task 3): a background task closes
    # collections idle beyond idle_timeout_minutes every minute, and shutdown
    # closes every open collection. Capture the registry BEFORE defining the
    # wrapper so a later create_app() cannot rebind which registry this
    # lifespan owns. (Starlette 1.x removed add_event_handler; wrap the
    # lifespan instead so cleanup runs after the SDK's session-manager
    # shutdown completes.)
    registry_to_close = collection_registry
    inner_lifespan = app.router.lifespan_context

    async def _close_idle_collections_forever() -> None:
        while True:
            await asyncio.sleep(COLLECTION_IDLE_SWEEP_SECONDS)
            try:
                await registry_to_close.close_idle()
                await run_in_threadpool(
                    _purge_expired_deleted_archives,
                    app_settings.data_dir,
                    app_settings.deleted_archive_retention_days,
                )
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Idle collection sweep failed")

    @asynccontextmanager
    async def lifespan_with_registry_close(a):
        idle_sweep_task = asyncio.create_task(_close_idle_collections_forever())
        try:
            async with inner_lifespan(a):
                yield
        finally:
            idle_sweep_task.cancel()
            with suppress(asyncio.CancelledError):
                await idle_sweep_task
            await registry_to_close.close_all()

    app.router.lifespan_context = lifespan_with_registry_close

    return app


def _bootstrap_first_admin(app_settings: Settings) -> None:
    """First-boot admin bootstrap, operating on the module-global store.

    Credentials come from ADMIN_USERNAME/ADMIN_PASSWORD when provided; when
    they are absent (zero-touch deployments) the password is generated and
    persisted (0600, atomic) in the data volume so an operator can retrieve
    it after the fact. The service still never comes up with zero accounts.

    MUST rebind the module globals (not build locals): create_app() captures
    ``user_store`` and the tool wrappers use ``sync_manager`` when called without
    custom_settings — the production path — so bootstrapping through a local
    instance would leave the serving app authenticating against the import-time
    (empty on first boot) store, and the sync manager resolving credentials
    through that same stale store ("Unknown user" on first boot). Regression-
    tested by test_first_boot_bootstrap_visible_to_serving_app.
    """
    global user_store, sync_manager
    enc_secret = get_encryption_secret(app_settings)
    user_store = UserStore(
        app_settings.users_file,
        encryption_secret=enc_secret or None,
        bootstrap_credentials_path=os.path.join(
            app_settings.data_dir, "initial-admin-password.txt"
        ),
        require_encryption=bool(enc_secret),
    )
    sync_manager = SyncManager(collection_registry, user_store, app_settings)
    if not user_store.list_users():
        username = app_settings.admin_username or "admin"
        generated = not app_settings.admin_password
        if not generated and (
            not app_settings.admin_password.strip()
            or len(app_settings.admin_password) < MIN_PASSWORD_LENGTH
        ):
            logger.error(
                "FATAL: ADMIN_PASSWORD must be at least %d characters and not whitespace-only.",
                MIN_PASSWORD_LENGTH,
            )
            raise SystemExit(1)
        password = app_settings.admin_password or secrets.token_urlsafe(18)
        credentials_path: Optional[str] = None
        if generated:
            # Persist BEFORE creating the account: if the password cannot be
            # stored, do not create an admin nobody can log in as.
            try:
                credentials_path = _write_initial_admin_credentials(app_settings, username, password)
            except OSError as e:
                logger.error(
                    "FATAL: no bootstrap credentials set and the generated admin password "
                    "could not be persisted in the data directory (%s). Set ADMIN_PASSWORD "
                    "explicitly or make the data directory writable.",
                    e,
                )
                raise SystemExit(1)
        try:
            user_store.bootstrap_admin(username, password)
        except ValueError as e:
            if credentials_path is not None:
                with suppress(OSError):
                    os.unlink(credentials_path)
            logger.error("FATAL: cannot bootstrap the initial admin account: %s", e)
            raise SystemExit(1)
        if generated:
            logger.info(
                "No ADMIN_USERNAME/ADMIN_PASSWORD set: bootstrapped initial admin %r with a "
                "generated password, stored with mode 0600 at %s. Read it with "
                "`docker exec <container> cat %s`, log in at the portal, then change the "
                "password (the file can be deleted afterwards).",
                username,
                credentials_path,
                credentials_path,
            )
        else:
            logger.info("Bootstrapped initial admin account %r", username)


def _write_initial_admin_credentials(app_settings: Settings, username: str, password: str) -> str:
    """Persist the generated first-boot admin credentials (atomic, 0600); returns the path."""
    path = os.path.join(app_settings.data_dir, "initial-admin-password.txt")
    os.makedirs(app_settings.data_dir, exist_ok=True)
    temp_fd, temp_path = tempfile.mkstemp(
        dir=app_settings.data_dir, prefix="initial-admin-", suffix=".tmp"
    )
    try:
        with os.fdopen(temp_fd, "w", encoding="utf-8") as f:
            f.write(
                "Anki-WebMCP first-boot admin credentials\n"
                "(generated because ADMIN_USERNAME/ADMIN_PASSWORD were not set)\n"
                f"\nusername: {username}\npassword: {password}\n"
                "\nLog in at the portal with these, then change the password from the\n"
                "portal or manage accounts in /admin. This file is not needed after the\n"
                "first login and can be deleted.\n"
            )
            f.flush()
            os.fsync(f.fileno())
        # mkstemp already creates the file 0o600; re-assert against umask oddities.
        os.chmod(temp_path, 0o600)
        os.replace(temp_path, path)
    except Exception:
        with suppress(OSError):
            os.remove(temp_path)
        raise
    return path


def _resolve_session_secret(app_settings: Settings) -> List[str]:
    """Zero-touch session-secret provisioning; returns fatal problems.

    When SESSION_SECRET is absent from the environment, generate one and
    persist it (0600, atomic) in the data volume; the same object handed in
    (the module-global settings in production) is updated in place so the
    serving app signs sessions with the generated secret. An explicitly set
    SESSION_SECRET always wins; a placeholder value is still rejected by
    validate_deployment_config.
    """
    if app_settings.session_secret:
        return []
    try:
        secret, path = load_or_create_session_secret(app_settings.data_dir)
    except OSError as e:
        return [
            "SESSION_SECRET is not set and could not be auto-generated inside the data "
            f"directory ({app_settings.data_dir!r}): {e}. Make the data directory writable "
            "or set SESSION_SECRET explicitly (openssl rand -hex 24)."
        ]
    object.__setattr__(app_settings, "session_secret", secret)
    logger.info(
        "SESSION_SECRET not provided: generated a deployment secret (persisted with mode "
        "0600 at %s; it is reused on every boot). Set SESSION_SECRET to override; delete "
        "the file to rotate.",
        path,
    )
    return []


def main():
    """Start uvicorn server, refusing unsafe configuration and bootstrapping the first admin."""
    problems = _resolve_session_secret(settings)
    problems.extend(validate_deployment_config(settings))
    if problems:
        for problem in problems:
            logger.error("FATAL: %s", problem)
        raise SystemExit(1)

    # Fail-closed bootstrap: a service with zero user accounts can never
    # authenticate anybody, so it must not come up.
    _bootstrap_first_admin(settings)

    logger.info("Starting Anki MCP Service on %s:%d (path: %s)", settings.mcp_host, settings.mcp_port, settings.mcp_path)
    logger.info("Authentication enabled (per-user MCP tokens via /data/users.json)")

    app = create_app()
    uvicorn.run(app, **_uvicorn_run_kwargs(settings))


if __name__ == "__main__":
    main()
