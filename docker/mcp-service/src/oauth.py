"""OAuth 2.1 authorization server for the MCP resource (claude.ai connectors).

claude.ai "custom connectors" speak the MCP authorization spec: they discover
this server via RFC 9728 protected-resource metadata, register themselves
through RFC 7591 dynamic client registration, and obtain the account's MCP
token through an authorization-code grant with mandatory PKCE (S256), later
refreshed via rotating refresh tokens. The authorization server is
deliberately minimal and only ever hands out the account's EXISTING MCP token
(:meth:`src.users.UserStore.peek_token`) as the access token — there is no
second token universe to administer or revoke.

Security posture (invariants):

- Authorization codes are single-use, expire after 60 seconds, and are bound
  to (client_id, redirect_uri, code_challenge). They live in memory only: a
  restart merely aborts in-flight flows, which clients retry from scratch.
- PKCE S256 is mandatory and compared in constant time.
- The authorize endpoint never redirects on a bad request: an unregistered
  redirect_uri yields a plain 400 (open-redirect protection), so the error
  path can never bounce the user to an attacker-chosen URL.
- Refresh tokens are persisted only as sha256 hashes, capped per username,
  and rotated on every use (presenting a used token burns it).
- Consent rides the portal's session cookie + CSRF machinery
  (:mod:`src.webauth`); the browser-facing pages are HTML, everything else
  answers JSON per the OAuth error conventions.
- No secrets (codes, verifiers, tokens, refresh tokens) are ever logged —
  only client ids and usernames, with %r.

stdlib only: no new pip dependencies.
"""

import base64
import hashlib
import hmac
import html
import json
import logging
import os
import re
import secrets
import tempfile
import threading
import time
from typing import Dict, List, Mapping, Optional, Tuple
from urllib.parse import quote, urlencode, urlparse

from starlette.concurrency import run_in_threadpool
from starlette.datastructures import FormData
from starlette.formparsers import MultiPartException
from starlette.requests import Request
from starlette.responses import (
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)

from .config import Settings
from .users import UserStore
from .webauth import (
    SESSION_COOKIE_NAME,
    SlidingWindowRateLimiter,
    issue_csrf,
    session_issued_before,
    verify_csrf,
    verify_session,
)

logger = logging.getLogger("anki_mcp.oauth")

# Authorization codes live 60 seconds: long enough to read a consent form,
# short enough that an intercepted code is nearly worthless (RFC 6749 4.1.2
# recommends <= 10 minutes; OAuth 2.1 draft pushes further).
CODE_TTL_SECONDS = 60

# OAuth access tokens expire after 1 hour; connectors renew transparently via
# rotating refresh tokens and grants can be revoked per app in the portal.
ACCESS_TOKEN_TTL_SECONDS = 3600

# Bound on live refresh / access tokens per username (oldest dropped first).
MAX_REFRESH_TOKENS_PER_USER = 10
MAX_ACCESS_TOKENS_PER_USER = 20

# RFC 7636 PKCE bounds: code_verifier is 43..128 unreserved chars; S256
# base64url(sha256) challenge is always 43 urlsafe base64 chars without padding.
_PKCE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")
_PKCE_CHALLENGE_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")

# Bounds on dynamic client registration. /register is unauthenticated (the
# MCP spec's DCR path), so it must not grow persisted state without limit:
# after MAX_CLIENTS records further registrations are refused, and per-record
# fields are length-capped. Generous enough that a household never hits them.
MAX_CLIENTS = 1000
MAX_CLIENT_NAME_CHARS = 128
MAX_REDIRECT_URIS_PER_CLIENT = 8
MAX_REDIRECT_URI_CHARS = 512
MAX_CODES_PER_USER = 20
MAX_STATE_CHARS = 512
MAX_ROTATED_REFRESH_HISTORY = 1000
ROTATED_REFRESH_TTL_SECONDS = 7 * 86400

# Pre-auth body cap for the OAuth endpoints, mirroring main.MAX_FORM_BODY_BYTES
# (which cannot be imported here without a circular import): the OAuth routes
# are exempt from token auth, so an unauthenticated caller must not be able to
# make the process buffer an unbounded body (JSON) or spool multipart file
# parts to disk before any validation runs.
MAX_BODY_BYTES = 64 * 1024

# The one scope this server issues; anything else requested is coerced to it.
SCOPE = "mcp"

# Token-endpoint responses (RFC 6749 5.1) must not be cached by any hop.
_NO_STORE_HEADERS = {"Cache-Control": "no-store", "Pragma": "no-cache"}


def _body_too_large(request: Request, max_bytes: int = MAX_BODY_BYTES) -> bool:
    """True when the request body must be refused before parsing.

    Reads headers only (no body bytes consumed) so an oversized form or JSON
    body is refused before starlette's parsers allocate for it. Chunked bodies
    are refused outright: the parser's per-field caps do not bound multipart
    file parts, and browsers never chunk these posts. Audit F-05: a declared
    Content-Length that fails int() parsing or is negative is also refused —
    int("-1") used to slip under the cap. A missing Content-Length passes
    here only because _enforce_body_limit bounds the bytes it streams.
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
    request: Request, max_bytes: int = MAX_BODY_BYTES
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
    request: Request,
    too_large: Response,
    malformed: Response,
    max_bytes: int = MAX_BODY_BYTES,
) -> Tuple[Optional[FormData], Optional[Response]]:
    """Parse the form under the streaming body cap with file parts banned.

    Returns ``(form, None)`` on success, or ``(None, response)`` —
    ``too_large`` when the body exceeds the cap (declared or while
    streaming), ``malformed`` when starlette's parser rejects the form body.
    ``max_files=0`` refuses every multipart file part at part-begin, before
    starlette spools anything to /tmp, and ``max_fields=20`` bounds the
    per-request field count (audit F-05). The error responses are passed in
    by the caller so each endpoint keeps its own shape (HTML for the
    browser-facing consent page, JSON for the machine token endpoint).
    """
    if not await _enforce_body_limit(request, max_bytes):
        return None, too_large
    try:
        form = await request.form(max_files=0, max_fields=20)
    except (MultiPartException, ValueError):
        return None, malformed
    return form, None


def _pkce_s256(verifier: str) -> str:
    """RFC 7636 S256 challenge: base64url(SHA256(verifier)), padding stripped."""
    digest = hashlib.sha256(verifier.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _hash_refresh_token(raw_token: str) -> str:
    """Storable form of a refresh token (sha256 hex); the raw value is never persisted."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


# Audit F-03: the only Host values trusted for URL construction — a plain
# hostname (letters, digits, dot, underscore, hyphen) or a bracketed IPv6
# literal, optionally with a numeric port. Quotes, spaces, commas and slashes
# can therefore never reach the WWW-Authenticate challenge or the discovery
# metadata built on top of public_base_url().
_VALID_HOST_RE = re.compile(
    r"^(?:[A-Za-z0-9._-]+|\[[0-9a-fA-F:]+\])(?::[0-9]{1,5})?$"
)


def public_base_url(request: Request, configured_base_url: str = "") -> str:
    """Externally visible origin for this deployment, never with a trailing
    slash so callers can safely build ``f"{base}/path"`` discovery URLs.

    ``configured_base_url`` (``Settings.public_base_url``) / ``PUBLIC_BASE_URL``
    wins when set. Otherwise the origin is derived from the ASGI scope: the
    scheme comes from ``request.url.scheme`` — never from the raw
    ``X-Forwarded-Proto`` header, because Uvicorn's ProxyHeadersMiddleware
    populates the scope scheme only when the peer IP is trusted
    (FORWARDED_ALLOW_IPS) — and the Host header's first comma-separated
    component must match :data:`_VALID_HOST_RE` (with an in-range port) or the
    host falls back to ``localhost``.
    """
    configured = configured_base_url.strip() or os.environ.get("PUBLIC_BASE_URL", "").strip()
    if configured:
        return configured.rstrip("/")

    scheme = (request.url.scheme or "http").split(",")[0].strip().lower()
    if scheme not in ("http", "https"):
        scheme = "http"

    raw_host = (
        request.headers.get("host") or request.url.netloc or "localhost"
    ).split(",")[0].strip()
    host = raw_host if _VALID_HOST_RE.match(raw_host) else "localhost"
    if ":" in host and not host.endswith("]"):
        try:
            port_ok = 1 <= int(host.rsplit(":", 1)[1]) <= 65535
        except ValueError:
            port_ok = False
        if not port_ok:
            host = "localhost"
    return f"{scheme}://{host}"


def _redirect_uri_allowed(uri: str) -> bool:
    """Registration-time rule: https anywhere, http only for loopback hosts.

    Fragments, ASCII control characters, whitespace, and embedded userinfo
    (``user:pass@host``) are rejected outright.
    """
    if not uri or any(ord(c) < 32 or ord(c) == 127 or c.isspace() or c in ";," for c in uri):
        return False
    try:
        parsed = urlparse(uri)
        port = parsed.port
    except ValueError:
        return False
    if not parsed.netloc or parsed.fragment:
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    if not _VALID_HOST_RE.match(parsed.netloc):
        return False
    if port is not None and not (1 <= port <= 65535):
        return False
    if parsed.scheme == "https":
        return True
    if parsed.scheme == "http":
        # urlparse lowercases the hostname and strips IPv6 brackets for us.
        return parsed.hostname in ("localhost", "127.0.0.1", "::1")
    return False


def _valid_redirect_uris(uris: object) -> bool:
    """A registration's redirect_uris field: a non-empty, bounded list of allowed URIs."""
    if not isinstance(uris, list) or not uris:
        return False
    if len(uris) > MAX_REDIRECT_URIS_PER_CLIENT:
        return False
    return all(
        isinstance(uri, str) and len(uri) <= MAX_REDIRECT_URI_CHARS and _redirect_uri_allowed(uri)
        for uri in uris
    )


def _append_redirect_params(redirect_uri: str, params: Dict[str, str]) -> str:
    """Append OAuth redirect params (code/error, then state) to a redirect URI.

    Values are percent-encoded (``state`` is client-supplied and unbounded, so
    echoing it raw could corrupt the Location header); the separator is ``&``
    when the URI already carries a query string.
    """
    encoded = "&".join(f"{name}={quote(value, safe='')}" for name, value in params.items())
    separator = "&" if "?" in redirect_uri else "?"
    return f"{redirect_uri}{separator}{encoded}"


class OAuthStore:
    """JSON-backed store for OAuth clients and refresh-token hashes.

    Persisted shape at ``<data_dir>/oauth_state.json``::

        {"clients": {client_id: {...}}, "refresh_tokens": {sha256_hex: {...}}}

    Persistence mirrors :class:`src.users.UserStore._save_atomic`: write to a
    ``mkstemp`` file in the same directory (created 0o600 by ``mkstemp``),
    fsync, chmod 0600, then ``os.replace`` so a crash can never leave a torn
    file behind. Authorization codes are deliberately NOT persisted — they
    live 60 seconds in memory only, and a restart just aborts in-flight flows.

    Load tolerance: a missing file is a fresh deployment (empty state). A
    corrupt/unreadable file is logged and treated as empty rather than fatal —
    unlike the account store (``src/users.py``), whose corruption must be
    fatal to protect existing accounts, losing OAuth state only costs each
    client a re-registration plus one consent round-trip, and refusing to
    boot over it would take the whole MCP service down for it. Individual
    records are loaded defensively (non-dict entries skipped) so a partially
    damaged file degrades instead of poisoning every client.

    Single-instance assumption: the lock is process-internal; run exactly one
    mcp-service replica per data dir.
    """

    # Hard cap on live authorization codes: consent retries or a runaway
    # client must not grow the in-memory map without limit. ``issue_code``
    # evicts the entry closest to expiry when the cap is reached; every live
    # code dies within CODE_TTL_SECONDS anyway.
    MAX_CODES = 250

    def __init__(self, file_path: str):
        self.file_path = file_path
        self._lock = threading.RLock()
        self._save_lock = threading.Lock()
        self._state_seq = 0
        self._written_seq = 0
        self._clients: Dict[str, dict] = {}
        self._refresh: Dict[str, dict] = {}
        self._access: Dict[str, dict] = {}
        self._codes: Dict[str, dict] = {}
        self._rotated_refresh: Dict[str, Tuple[str, str, float]] = {}
        self._load()

    # -- persistence ---------------------------------------------------------

    def _load(self) -> None:
        if not os.path.exists(self.file_path):
            logger.info("No OAuth state at %s; starting with an empty state", self.file_path)
            return
        try:
            with open(self.file_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                raise ValueError("expected a JSON object")
            clients = data.get("clients", {})
            refresh = data.get("refresh_tokens", {})
            access = data.get("access_tokens", {})
            rotated = data.get("rotated_refresh_tokens", {})
            if (
                not isinstance(clients, dict)
                or not isinstance(refresh, dict)
                or not isinstance(access, dict)
            ):
                raise ValueError("expected a JSON object with clients/refresh_tokens/access_tokens objects")

            loaded_clients: Dict[str, dict] = {}
            for key, rec in clients.items():
                if not isinstance(rec, dict):
                    continue
                uris = rec.get("redirect_uris")
                if not isinstance(uris, list) or not all(isinstance(u, str) for u in uris):
                    continue
                try:
                    float(rec.get("created_at", 0.0))
                except (TypeError, ValueError):
                    continue
                loaded_clients[str(key)] = {**rec, "redirect_uris": list(uris)}

            loaded_refresh: Dict[str, dict] = {}
            for key, rec in refresh.items():
                if not isinstance(rec, dict):
                    continue
                if not isinstance(rec.get("username"), str) or not rec.get("username"):
                    continue
                if not isinstance(rec.get("client_id"), str) or not rec.get("client_id"):
                    continue
                try:
                    float(rec.get("created_at", 0.0))
                except (TypeError, ValueError):
                    continue
                loaded_refresh[str(key)] = dict(rec)

            now = time.time()
            loaded_access: Dict[str, dict] = {}
            for key, rec in access.items():
                if not isinstance(rec, dict):
                    continue
                if not isinstance(rec.get("username"), str) or not rec.get("username"):
                    continue
                try:
                    expires_at = float(rec.get("expires_at", 0.0))
                    float(rec.get("created_at", 0.0))
                except (TypeError, ValueError):
                    continue
                if expires_at > now:
                    loaded_access[str(key)] = dict(rec)

            rotated_cutoff = now - ROTATED_REFRESH_TTL_SECONDS
            loaded_rotated: Dict[str, Tuple[str, str, float]] = {}
            if isinstance(rotated, dict):
                for key, rec in rotated.items():
                    if not isinstance(rec, dict):
                        continue
                    gid = rec.get("grant_id")
                    uname = rec.get("username")
                    try:
                        rotated_at = float(rec.get("rotated_at", 0.0))
                    except (TypeError, ValueError):
                        continue
                    if (
                        isinstance(gid, str)
                        and gid
                        and isinstance(uname, str)
                        and uname
                        and rotated_at >= rotated_cutoff
                    ):
                        loaded_rotated[str(key)] = (gid, uname, rotated_at)
            if len(loaded_rotated) > MAX_ROTATED_REFRESH_HISTORY:
                loaded_rotated = dict(list(loaded_rotated.items())[-MAX_ROTATED_REFRESH_HISTORY:])
        except (OSError, ValueError, TypeError, AttributeError) as e:
            logger.warning(
                "OAuth state at %s is unreadable or corrupt (%s); starting fresh "
                "(clients re-register; refresh tokens re-consent)",
                self.file_path,
                e,
            )
            return
        self._clients = loaded_clients
        self._refresh = loaded_refresh
        self._access = loaded_access
        self._rotated_refresh = loaded_rotated
        logger.info(
            "Loaded %d OAuth clients, %d refresh-token hashes, %d active access tokens, "
            "and %d rotated refresh hashes from %s",
            len(self._clients),
            len(self._refresh),
            len(self._access),
            len(self._rotated_refresh),
            self.file_path,
        )

    def _backup_state_locked(self) -> Tuple[dict, dict, dict, dict]:
        """Caller holds ``_lock``. Shallow-copy persisted maps for rollback on save failure."""
        return (
            dict(self._clients),
            dict(self._refresh),
            dict(self._access),
            dict(self._rotated_refresh),
        )

    def _restore_state_if_seq(self, seq: int, backup: Tuple[dict, dict, dict, dict]) -> None:
        """Rollback in-memory state if no newer mutation superseded ``seq``."""
        with self._lock:
            if self._state_seq == seq:
                self._clients, self._refresh, self._access, self._rotated_refresh = backup

    def _snapshot_locked(self) -> Tuple[int, dict]:
        """Caller holds ``_lock``. Produce a deep-copied JSON-serializable state snapshot."""
        self._state_seq += 1
        now = time.time()
        rotated_cutoff = now - ROTATED_REFRESH_TTL_SECONDS
        non_expired_rotated = [
            (k, v) for k, v in self._rotated_refresh.items() if v[2] >= rotated_cutoff
        ]
        if len(non_expired_rotated) > MAX_ROTATED_REFRESH_HISTORY:
            non_expired_rotated = non_expired_rotated[-MAX_ROTATED_REFRESH_HISTORY:]
        payload = {
            "clients": {
                k: {**v, "redirect_uris": list(v.get("redirect_uris", []))}
                for k, v in self._clients.items()
            },
            "refresh_tokens": {k: dict(v) for k, v in self._refresh.items()},
            "access_tokens": {
                k: dict(v)
                for k, v in self._access.items()
                if float(v.get("expires_at", 0.0)) > now
            },
            "rotated_refresh_tokens": {
                k: {"grant_id": v[0], "username": v[1], "rotated_at": v[2]}
                for k, v in non_expired_rotated
            },
        }
        return self._state_seq, payload

    def _write_snapshot_atomic(self, seq: int, payload: dict) -> None:
        """Persist a snapshot outside ``_lock`` under ``_save_lock``, skipping superseded seqs."""
        with self._save_lock:
            if seq <= self._written_seq:
                return
            payload_text = json.dumps(payload, indent=2)
            dir_name = os.path.dirname(self.file_path)
            if dir_name:
                os.makedirs(dir_name, mode=0o700, exist_ok=True)

            temp_fd, temp_path = tempfile.mkstemp(
                dir=dir_name if dir_name else ".", prefix="oauth_", suffix=".tmp"
            )
            try:
                with os.fdopen(temp_fd, "w", encoding="utf-8") as f:
                    f.write(payload_text)
                    f.flush()
                    os.fsync(f.fileno())
                # mkstemp already creates the file 0o600; re-assert in case of umask oddities.
                os.chmod(temp_path, 0o600)
                os.replace(temp_path, self.file_path)
                self._written_seq = seq
            except Exception as e:
                if os.path.exists(temp_path):
                    try:
                        os.remove(temp_path)
                    except OSError:
                        pass
                logger.error("Failed to atomically save OAuth state to %s: %s", self.file_path, e)
                raise

    def _save_atomic(self) -> None:
        """Snapshot under ``_lock`` and persist atomically under ``_save_lock``."""
        with self._lock:
            seq, payload = self._snapshot_locked()
        self._write_snapshot_atomic(seq, payload)

    # -- clients -------------------------------------------------------------

    def register_client(
        self, client_name: str, redirect_uris: List[str], token_endpoint_auth_method: str = "none"
    ) -> Optional[dict]:
        """Register a dynamically-registered public client; returns its record.

        The MAX_CLIENTS bound is decided HERE — check, evict, add — under the
        store lock, so concurrent registrations cannot race past the cap. At
        capacity the oldest client that no live refresh grant, authorization
        code, or active access token references is evicted to make room.
        """
        client_id = secrets.token_urlsafe(16)
        now = time.time()
        record = {
            "client_id": client_id,
            "client_name": client_name,
            "redirect_uris": list(redirect_uris),
            "token_endpoint_auth_method": token_endpoint_auth_method,
            "created_at": now,
        }
        with self._lock:
            backup = self._backup_state_locked()
            if len(self._clients) >= MAX_CLIENTS:
                referenced = (
                    {rec.get("client_id") for rec in self._refresh.values()}
                    | {
                        rec.get("client_id")
                        for rec in self._codes.values()
                        if float(rec.get("expires_at", 0.0)) > now
                    }
                    | {
                        rec.get("client_id")
                        for rec in self._access.values()
                        if float(rec.get("expires_at", 0.0)) > now
                    }
                )
                candidates = sorted(
                    (
                        (known_id, known_record)
                        for known_id, known_record in self._clients.items()
                        if known_id not in referenced
                    ),
                    key=lambda item: float(item[1].get("created_at", 0.0)),
                )
                if not candidates:
                    return None
                evicted_id, _evicted_record = candidates[0]
                del self._clients[evicted_id]
                logger.warning(
                    "OAuth client store at capacity (%d): evicted unreferenced client %r",
                    MAX_CLIENTS,
                    evicted_id,
                )
            self._clients[client_id] = record
            seq, snapshot = self._snapshot_locked()
        try:
            self._write_snapshot_atomic(seq, snapshot)
        except Exception:
            self._restore_state_if_seq(seq, backup)
            raise
        logger.info(
            "Registered OAuth client %r (%d redirect URIs)", client_id, len(record["redirect_uris"])
        )
        # Copy semantics like UserStore: callers can never mutate store state.
        copy = dict(record)
        copy["redirect_uris"] = list(record["redirect_uris"])
        return copy

    def get_client(self, client_id: str) -> Optional[dict]:
        """One client record as a copy, or None when the client_id is unknown."""
        with self._lock:
            record = self._clients.get(client_id)
        if record is None:
            return None
        copy = dict(record)
        copy["redirect_uris"] = list(record["redirect_uris"])
        return copy

    # -- authorization codes (in memory only; 60s TTL; single-use) -----------

    def purge_expired_codes(self) -> None:
        """Drop expired in-memory codes; called internally on issue/redeem."""
        now = time.time()
        with self._lock:
            expired = [
                code for code, record in self._codes.items() if now >= record["expires_at"]
            ]
            for code in expired:
                del self._codes[code]

    def issue_code(
        self, client_id: str, redirect_uri: str, username: str, scope: str, code_challenge: str
    ) -> str:
        """Mint a single-use authorization code bound to the consented request."""
        with self._lock:
            self.purge_expired_codes()
            user_codes = [
                (c, rec) for c, rec in self._codes.items() if rec.get("username") == username
            ]
            while len(user_codes) >= MAX_CODES_PER_USER:
                oldest_c, _ = min(user_codes, key=lambda kv: kv[1].get("expires_at", 0.0))
                del self._codes[oldest_c]
                user_codes = [(c, rec) for c, rec in user_codes if c != oldest_c]
                logger.warning(
                    "OAuth per-user code cap (%d) reached for %r: evicted soonest-expiring code",
                    MAX_CODES_PER_USER,
                    username,
                )
            if len(self._codes) >= self.MAX_CODES:
                oldest, _record = min(
                    self._codes.items(), key=lambda kv: kv[1].get("expires_at", 0.0)
                )
                del self._codes[oldest]
                logger.warning(
                    "OAuth authorization-code store at capacity (%d): evicted the "
                    "soonest-expiring code",
                    self.MAX_CODES,
                )
            code = secrets.token_urlsafe(32)
            now = time.time()
            self._codes[code] = {
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "username": username,
                "scope": scope,
                "code_challenge": code_challenge,
                # Audit F-02: lets the token exchange refuse codes minted
                # before the user's revocation epochs.
                "created_at": now,
                "expires_at": now + CODE_TTL_SECONDS,
            }
        logger.info("Issued authorization code for %r (client %r)", username, client_id)
        return code

    def redeem_code(
        self, code: str, client_id: str, redirect_uri: str, code_verifier: str
    ) -> Optional[dict]:
        """Consume an authorization code; ``{"username", "scope", "created_at"}`` or None.

        The code is deleted on ANY redemption attempt (pop first), so an
        intercepted-and-replayed code is dead even when the first attempt
        failed PKCE. Every failure — unknown, expired, wrong client, wrong
        redirect_uri, PKCE mismatch — returns the same None: the token
        endpoint reports a constant ``invalid_grant`` with no oracle detail.
        """
        with self._lock:
            self.purge_expired_codes()
            record = self._codes.pop(code, None) if code else None
        if record is None:
            return None
        if time.time() >= record["expires_at"]:
            return None
        if record["client_id"] != client_id or record["redirect_uri"] != redirect_uri:
            return None
        if not isinstance(code_verifier, str) or not _PKCE_VERIFIER_RE.fullmatch(code_verifier):
            return None
        if not hmac.compare_digest(_pkce_s256(code_verifier), record["code_challenge"]):
            return None
        return {
            "username": record["username"],
            "scope": record["scope"],
            "created_at": float(record.get("created_at") or 0.0),
        }

    def drop_user(self, username: str) -> None:
        """Drop every authorization code, refresh grant, and access token for ``username``.

        Audit F-01: codes and grants are keyed by the username string, so an
        account deleted and recreated under the same name would otherwise
        inherit the previous holder's in-flight connector credentials. Codes
        are in-memory only (nothing to persist); removed refresh/access tokens
        are persisted immediately so a restart cannot resurrect them.
        """
        snapshot_info = None
        backup = None
        with self._lock:
            backup = self._backup_state_locked()
            self._codes = {
                code: record
                for code, record in self._codes.items()
                if record.get("username") != username
            }
            had_rotated = any(info[1] == username for info in self._rotated_refresh.values())
            self._rotated_refresh = {
                th: info for th, info in self._rotated_refresh.items() if info[1] != username
            }
            stale_refresh = [
                token_hash
                for token_hash, record in self._refresh.items()
                if record.get("username") == username
            ]
            for token_hash in stale_refresh:
                del self._refresh[token_hash]
            stale_access = [
                token_hash
                for token_hash, record in self._access.items()
                if record.get("username") == username
            ]
            for token_hash in stale_access:
                del self._access[token_hash]
            if stale_refresh or stale_access or had_rotated:
                snapshot_info = self._snapshot_locked()
        if snapshot_info is not None:
            try:
                self._write_snapshot_atomic(*snapshot_info)
            except Exception:
                self._restore_state_if_seq(snapshot_info[0], backup)
                raise
            logger.info(
                "Dropped OAuth state for %r (%d refresh grant(s), %d access token(s), codes included)",
                username,
                len(stale_refresh),
                len(stale_access),
            )

    # -- refresh tokens (persisted as sha256 hashes; rotated on use) ---------

    def peek_refresh(self, raw_token: str) -> Optional[dict]:
        """Non-consuming read of a refresh-token record (a copy), or None.

        Lets the token endpoint resolve the account's revocation epoch BEFORE
        :meth:`rotate_refresh` burns the presented token, so a pre-epoch grant
        can be refused without minting a replacement.
        """
        with self._lock:
            record = self._refresh.get(_hash_refresh_token(raw_token))
        return dict(record) if record is not None else None

    def _record_rotated_refresh_locked(self, token_hash: str, grant_id: str, username: str) -> None:
        now = time.time()
        cutoff = now - ROTATED_REFRESH_TTL_SECONDS
        stale = [k for k, v in self._rotated_refresh.items() if v[2] < cutoff]
        for k in stale:
            del self._rotated_refresh[k]
        while len(self._rotated_refresh) >= MAX_ROTATED_REFRESH_HISTORY:
            del self._rotated_refresh[next(iter(self._rotated_refresh))]
        self._rotated_refresh[token_hash] = (grant_id, username, now)

    def _revoke_grant_id_locked(self, grant_id: str) -> bool:
        removed = False
        for k in [k for k, v in self._refresh.items() if v.get("grant_id") == grant_id]:
            del self._refresh[k]
            removed = True
        for k in [k for k, v in self._access.items() if v.get("grant_id") == grant_id]:
            del self._access[k]
            removed = True
        return removed

    def issue_refresh(self, username: str, client_id: str) -> str:
        """Mint a refresh token; only its sha256 is persisted. Returns the raw value."""
        with self._lock:
            backup = self._backup_state_locked()
            raw = self._store_refresh_locked(username, client_id)
            seq, snapshot = self._snapshot_locked()
        try:
            self._write_snapshot_atomic(seq, snapshot)
        except Exception:
            self._restore_state_if_seq(seq, backup)
            raise
        logger.info("Issued refresh token for %r (client %r)", username, client_id)
        return raw

    def rotate_refresh(
        self, raw_token: str, expected_client_id: str, min_created_at: float = 0.0
    ) -> Optional[Tuple[str, dict]]:
        """Consume ``raw_token`` and issue a fresh one; None on any rejection.

        Presented tokens are burned on disk even when validation fails (wrong
        client or pre-epoch), and reuse of a previously rotated refresh token
        revokes its entire ``grant_id``.
        """
        if not isinstance(raw_token, str) or not raw_token:
            return None
        token_hash = _hash_refresh_token(raw_token)
        snapshot_info = None
        result = None
        with self._lock:
            backup = self._backup_state_locked()
            record = self._refresh.pop(token_hash, None)
            if record is None:
                reused = self._rotated_refresh.get(token_hash)
                if reused is not None:
                    gid, owner, _ts = reused
                    if self._revoke_grant_id_locked(gid):
                        snapshot_info = self._snapshot_locked()
                    logger.warning(
                        "OAuth refresh token reuse detected for %r (grant %r); revoked grant",
                        owner,
                        gid,
                    )
            elif record.get("client_id") != expected_client_id or float(record.get("created_at", 0.0)) < min_created_at:
                snapshot_info = self._snapshot_locked()
            else:
                grant_id = record.get("grant_id") or secrets.token_urlsafe(16)
                self._record_rotated_refresh_locked(token_hash, grant_id, record["username"])
                new_raw = self._store_refresh_locked(
                    record["username"], record["client_id"], grant_id=grant_id
                )
                snapshot_info = self._snapshot_locked()
                out = dict(record)
                out["grant_id"] = grant_id
                result = (new_raw, out)
        if snapshot_info is not None:
            try:
                self._write_snapshot_atomic(*snapshot_info)
            except Exception:
                self._restore_state_if_seq(snapshot_info[0], backup)
                raise
        return result

    def _store_refresh_locked(
        self, username: str, client_id: str, grant_id: Optional[str] = None
    ) -> str:
        """Caller holds the lock. Enforce the per-username cap (drop oldest)."""
        same_user = sorted(
            (
                (token_hash, record)
                for token_hash, record in self._refresh.items()
                if record.get("username") == username
            ),
            key=lambda item: float(item[1].get("created_at", 0.0)),
        )
        overflow = len(same_user) - MAX_REFRESH_TOKENS_PER_USER + 1
        for token_hash, evicted in same_user[: max(overflow, 0)]:
            del self._refresh[token_hash]
            evicted_gid = evicted.get("grant_id")
            if evicted_gid:
                for ak in [
                    k for k, v in self._access.items() if v.get("grant_id") == evicted_gid
                ]:
                    del self._access[ak]
        raw = secrets.token_urlsafe(32)
        gid = grant_id or secrets.token_urlsafe(16)
        self._refresh[_hash_refresh_token(raw)] = {
            "username": username,
            "client_id": client_id,
            "grant_id": gid,
            "created_at": time.time(),
        }
        return raw

    def _store_access_locked(
        self, username: str, client_id: str, grant_id: str, scope: str = SCOPE
    ) -> Tuple[str, int]:
        """Caller holds the lock. Issue a bounded, expiring hashed OAuth access token."""
        now = time.time()
        # Opportunistically purge expired tokens before enforcing per-user cap.
        expired = [k for k, v in self._access.items() if float(v.get("expires_at", 0.0)) <= now]
        for k in expired:
            del self._access[k]
        same_user = sorted(
            (
                (token_hash, rec)
                for token_hash, rec in self._access.items()
                if rec.get("username") == username
            ),
            key=lambda item: float(item[1].get("created_at", 0.0)),
        )
        overflow = len(same_user) - MAX_ACCESS_TOKENS_PER_USER + 1
        for token_hash, _rec in same_user[: max(overflow, 0)]:
            del self._access[token_hash]
        raw = secrets.token_urlsafe(32)
        self._access[_hash_refresh_token(raw)] = {
            "username": username,
            "client_id": client_id,
            "grant_id": grant_id,
            "scope": scope,
            "created_at": now,
            "expires_at": now + ACCESS_TOKEN_TTL_SECONDS,
        }
        return raw, ACCESS_TOKEN_TTL_SECONDS

    def issue_grant_tokens(
        self, username: str, client_id: str, scope: str = SCOPE
    ) -> Tuple[str, str, int]:
        """Issue an independent revocable access token + rotating refresh token for a grant."""
        grant_id = secrets.token_urlsafe(16)
        with self._lock:
            backup = self._backup_state_locked()
            refresh_raw = self._store_refresh_locked(username, client_id, grant_id=grant_id)
            access_raw, expires_in = self._store_access_locked(username, client_id, grant_id, scope)
            seq, snapshot = self._snapshot_locked()
        try:
            self._write_snapshot_atomic(seq, snapshot)
        except Exception:
            self._restore_state_if_seq(seq, backup)
            raise
        logger.info("Issued OAuth tokens for %r (client %r)", username, client_id)
        return access_raw, refresh_raw, expires_in

    def rotate_grant_tokens(
        self,
        raw_refresh: str,
        expected_client_id: str,
        min_created_at: float = 0.0,
    ) -> Optional[Tuple[str, str, int, dict]]:
        """Atomically rotate a refresh token and mint a fresh bound access token."""
        if not isinstance(raw_refresh, str) or not raw_refresh:
            return None
        token_hash = _hash_refresh_token(raw_refresh)
        snapshot_info = None
        result = None
        with self._lock:
            backup = self._backup_state_locked()
            record = self._refresh.pop(token_hash, None)
            if record is None:
                reused = self._rotated_refresh.get(token_hash)
                if reused is not None:
                    gid, owner, _ts = reused
                    if self._revoke_grant_id_locked(gid):
                        snapshot_info = self._snapshot_locked()
                    logger.warning(
                        "OAuth refresh token reuse detected for %r (grant %r); revoked grant",
                        owner,
                        gid,
                    )
            elif record.get("client_id") != expected_client_id or float(record.get("created_at", 0.0)) < min_created_at:
                snapshot_info = self._snapshot_locked()
            else:
                grant_id = record.get("grant_id") or secrets.token_urlsafe(16)
                self._record_rotated_refresh_locked(token_hash, grant_id, record["username"])
                new_refresh = self._store_refresh_locked(
                    record["username"], record["client_id"], grant_id=grant_id
                )
                access_raw, expires_in = self._store_access_locked(
                    record["username"], record["client_id"], grant_id, SCOPE
                )
                snapshot_info = self._snapshot_locked()
                out = dict(record)
                out["grant_id"] = grant_id
                result = (access_raw, new_refresh, expires_in, out)
        if snapshot_info is not None:
            try:
                self._write_snapshot_atomic(*snapshot_info)
            except Exception:
                self._restore_state_if_seq(snapshot_info[0], backup)
                raise
        return result

    def authenticate_access_token(self, raw_token: str) -> Optional[dict]:
        """Resolve an OAuth access token to ``{"username", "client_id", "grant_id", ...}``."""
        if not isinstance(raw_token, str) or not raw_token:
            return None
        token_hash = _hash_refresh_token(raw_token)
        now = time.time()
        with self._lock:
            record = self._access.get(token_hash)
            if record is None:
                return None
            if now >= float(record.get("expires_at", 0.0)):
                return None
            return dict(record)

    def list_user_grants(self, username: str, min_created_at: float = 0.0) -> List[dict]:
        """Return active OAuth grants for ``username`` postdating ``min_created_at``, sorted newest-first."""
        with self._lock:
            grants: List[dict] = []
            seen_gids: set[str] = set()
            for token_hash, record in self._refresh.items():
                if record.get("username") != username:
                    continue
                created_at = float(record.get("created_at") or 0.0)
                if created_at < min_created_at:
                    continue
                gid = record.get("grant_id") or f"legacy:{token_hash[:12]}"
                if gid in seen_gids:
                    continue
                seen_gids.add(gid)
                client_id = str(record.get("client_id", ""))
                client = self._clients.get(client_id)
                client_name = (client or {}).get("client_name") or client_id or "OAuth client"
                grants.append(
                    {
                        "grant_id": gid,
                        "client_id": client_id,
                        "client_name": str(client_name),
                        "created_at": created_at,
                    }
                )
        grants.sort(key=lambda g: g["created_at"], reverse=True)
        return grants

    def revoke_grant(self, username: str, grant_id: str) -> bool:
        """Revoke an OAuth grant (all its refresh and access tokens) for ``username``."""
        if not grant_id:
            return False
        snapshot_info = None
        with self._lock:
            backup = self._backup_state_locked()
            removed = False
            for token_hash, record in list(self._refresh.items()):
                if record.get("username") != username:
                    continue
                rec_gid = record.get("grant_id") or f"legacy:{token_hash[:12]}"
                if rec_gid == grant_id:
                    del self._refresh[token_hash]
                    removed = True
            for token_hash, record in list(self._access.items()):
                if record.get("username") != username:
                    continue
                if record.get("grant_id") == grant_id:
                    del self._access[token_hash]
                    removed = True
            if removed:
                snapshot_info = self._snapshot_locked()
        if snapshot_info is not None:
            try:
                self._write_snapshot_atomic(*snapshot_info)
            except Exception:
                self._restore_state_if_seq(snapshot_info[0], backup)
                raise
            logger.info("Revoked OAuth grant %r for %r", grant_id, username)
        return removed


def _consent_page(
    client_name: str, values: Dict[str, str], csrf_token: str, username: str = ""
) -> str:
    """Consent card, styled consistently with the portal (light/dark adaptive).

    Every original authorize query parameter is echoed back as a hidden input
    so the POST re-validates the exact request the user consented to. Shows
    the signed-in account, requested scope, full redirect URI, and emphasized
    redirect destination host.
    """
    redirect_uri = values.get("redirect_uri", "")
    redirect_host = urlparse(redirect_uri).hostname or "(unknown)"
    user_line = (
        f'<p class="meta">Signed in as <strong>{html.escape(username)}</strong></p>'
        if username
        else ""
    )
    hidden = "".join(
        f'\n  <input type="hidden" name="{html.escape(name)}" value="{html.escape(value)}">'
        for name, value in values.items()
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Anki MCP - Authorize client</title>
<link rel="stylesheet" href="/static/app.css">
</head>
<body class="centered-page">
<main class="auth-card">
<h1>Authorize client</h1>
{user_line}
<p><strong>{html.escape(client_name or "Unnamed OAuth Client")}</strong> requests access to your Anki collection.</p>
<div class="consent-details">
  <p><strong>Scope:</strong> <code>{html.escape(values.get("scope", SCOPE))}</code> — read, search, review, create, edit, and sync decks, cards, notes, and media.</p>
  <p>The access token will be delivered to host: <strong>{html.escape(redirect_host)}</strong></p>
  <p class="muted small">Redirect URI: <code>{html.escape(redirect_uri)}</code></p>
</div>
<form method="post" action="/oauth/authorize" class="btn-row">
  <input type="hidden" name="csrf_token" value="{html.escape(csrf_token)}">{hidden}
  <button type="submit" name="decision" value="allow" class="primary">Allow</button>
  <button type="submit" name="decision" value="deny" class="secondary">Deny</button>
</form>
</main>
</body>
</html>"""


def add_oauth_routes(app, store: OAuthStore, user_store: UserStore, settings: Settings) -> None:
    """Register the OAuth discovery/registration/authorize/token routes.

    Handlers close over THIS call's ``store``/``user_store``/``settings``
    (the same capture discipline create_app applies to its portal handlers),
    so a later create_app() rebind of the module globals cannot reach into
    an already-serving app.
    """

    register_limiter = SlidingWindowRateLimiter(max_requests=20, window_seconds=3600)
    token_limiter = SlidingWindowRateLimiter(max_requests=60, window_seconds=300)
    authorize_limiter = SlidingWindowRateLimiter(max_requests=30, window_seconds=300)
    app.state.oauth_register_limiter = register_limiter
    app.state.oauth_token_limiter = token_limiter
    app.state.oauth_authorize_limiter = authorize_limiter

    def _client_ip(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    def _param(params: Mapping, name: str) -> str:
        """A stringified form/query parameter, or "" when absent (never "None")."""
        value = params.get(name)
        return str(value) if value is not None else ""

    def _session_username(request: Request) -> Optional[str]:
        """The portal session's username, or None.

        Same posture as the portal's get_session_user (main.py): signed-cookie
        validity alone is not enough — the account must still exist, and the
        cookie must postdate the account's session-revocation epoch, so a
        cookie captured before a password reset cannot drive the consent flow
        (the stale-session-to-code-mint chain).
        """
        session_value = request.cookies.get(SESSION_COOKIE_NAME)
        if not session_value:
            return None
        username = verify_session(settings.session_secret, session_value)
        if username is None:
            return None
        issued_at = session_issued_before(session_value)
        if issued_at is None:
            return None
        user = user_store.get_user(username)
        if user is None:
            return None
        # Audit F-01: the floor includes created_at (defense in depth), so a
        # username REUSED after deletion rejects cookies minted for the
        # previous account even if a legacy load left the epochs at 0.0.
        cutoff = max(float(user.created_at or 0.0), float(user.sessions_invalid_before or 0.0))
        if issued_at < cutoff:
            return None
        return username

    def _validate_authorize(params: Mapping):
        """Shared GET/POST authorize validation; returns (client, values) or (None, error).

        Failures are plain 400s and NEVER a redirect: echoing an unvalidated
        redirect_uri would turn the endpoint into an open redirector.
        """
        client_id = _param(params, "client_id")
        client = store.get_client(client_id)
        if client is None:
            return None, PlainTextResponse("unknown client", status_code=400)
        redirect_uri = _param(params, "redirect_uri")
        if redirect_uri not in client["redirect_uris"]:
            return None, PlainTextResponse(
                "redirect_uri is not registered for this client", status_code=400
            )
        if _param(params, "response_type") != "code":
            return None, PlainTextResponse("unsupported response_type", status_code=400)
        code_challenge = _param(params, "code_challenge")
        if (
            not _PKCE_CHALLENGE_RE.fullmatch(code_challenge)
            or _param(params, "code_challenge_method") != "S256"
        ):
            return None, PlainTextResponse("PKCE S256 code_challenge is required", status_code=400)
        state = _param(params, "state")
        if len(state) > MAX_STATE_CHARS:
            return None, PlainTextResponse("state parameter too long", status_code=400)
        values = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            # Scope is coerced, not echoed: this server issues exactly one
            # scope, so a client requesting e.g. "admin openid" must not get
            # it back as a privilege claim.
            "scope": SCOPE,
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
        return client, values

    # -- discovery -------------------------------------------------------------

    async def protected_resource_metadata(request: Request) -> JSONResponse:
        """RFC 9728: this is the protected resource; here is its authorization server."""
        base = public_base_url(request, settings.public_base_url)
        norm_mcp = "/" + settings.mcp_path.strip("/")
        resource_url = base if norm_mcp == "/" else f"{base}{norm_mcp}"
        return JSONResponse(
            {"resource": resource_url, "authorization_servers": [base]},
            headers={"Cache-Control": "no-store", "Vary": "Host"},
        )

    async def authorization_server_metadata(request: Request) -> JSONResponse:
        """The authorization server's metadata (base URL is configured or proxy-aware)."""
        base = public_base_url(request, settings.public_base_url)
        return JSONResponse(
            {
                "issuer": base,
                "authorization_endpoint": f"{base}/oauth/authorize",
                "token_endpoint": f"{base}/oauth/token",
                "registration_endpoint": f"{base}/register",
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "token_endpoint_auth_methods_supported": ["none"],
                "code_challenge_methods_supported": ["S256"],
                "scopes_supported": [SCOPE],
            },
            headers={"Cache-Control": "no-store", "Vary": "Host"},
        )

    # -- dynamic client registration (RFC 7591) ---------------------------------

    async def dynamic_register(request: Request) -> JSONResponse:
        if not register_limiter.allow(_client_ip(request)):
            return JSONResponse(
                {"error": "invalid_request", "error_description": "rate limit exceeded"},
                status_code=429,
                headers={"Retry-After": "60", **_NO_STORE_HEADERS},
            )
        # Pre-auth endpoint: cap the body before JSON parsing allocates for
        # it. _enforce_body_limit streams under the cap and caches the bytes,
        # so request.json() parses the bounded buffer instead of re-reading
        # the socket (audit F-05).
        if not await _enforce_body_limit(request):
            return JSONResponse({"error": "invalid_request", "error_description": "body too large"}, status_code=413)
        try:
            body = await request.json()
        except (ValueError, UnicodeDecodeError):
            body = None
        if not isinstance(body, dict) or not _valid_redirect_uris(body.get("redirect_uris")):
            return JSONResponse({"error": "invalid_client_metadata"}, status_code=400)
        client_name = body.get("client_name")
        if not isinstance(client_name, str) or len(client_name) > MAX_CLIENT_NAME_CHARS:
            return JSONResponse({"error": "invalid_client_metadata"}, status_code=400)
        # Unauthenticated growth bound lives inside register_client (atomic
        # check+evict+add under the store lock): a full store self-heals by
        # evicting the oldest client no refresh grant references, and None
        # means nothing could be evicted. Audit F-14: the registration fsyncs
        # oauth_state.json, so run the synchronous store write in the
        # threadpool instead of blocking the event loop on the disk.
        record = await run_in_threadpool(
            store.register_client,
            client_name,
            [str(uri) for uri in body["redirect_uris"]],
        )
        if record is None:
            logger.warning("OAuth client registration refused: at capacity (%d)", MAX_CLIENTS)
            return JSONResponse({"error": "invalid_client_metadata"}, status_code=400)
        return JSONResponse(
            {
                "client_id": record["client_id"],
                "client_name": record["client_name"],
                "redirect_uris": record["redirect_uris"],
                "token_endpoint_auth_method": record["token_endpoint_auth_method"],
            },
            status_code=201,
        )

    # -- authorize (browser consent; portal session required) -------------------

    async def authorize_get(request: Request) -> Response:
        client, values_or_error = _validate_authorize(request.query_params)
        if client is None:
            return values_or_error
        username = _session_username(request)
        if username is None:
            # The portal login is the front door. The full authorize URL rides
            # along as a validated `next` parameter so the post-login redirect
            # lands the user back on this consent flow instead of the portal
            # home (the claude.ai-initiated navigation is cross-site, so the
            # session cookie may not even have been sent here).
            target = request.url.path + ("?" + request.url.query if request.url.query else "")
            return RedirectResponse(f"/login?next={quote(target, safe='')}", status_code=302)
        session_value = request.cookies.get(SESSION_COOKIE_NAME, "")
        csrf_token = issue_csrf(session_value)
        parsed_redir = urlparse(values_or_error["redirect_uri"])
        redir_origin = f"{parsed_redir.scheme}://{parsed_redir.netloc}" if parsed_redir.netloc else "'none'"
        consent_csp = (
            "default-src 'none'; "
            "style-src 'self'; "
            "script-src 'self'; "
            "img-src 'self'; "
            "base-uri 'self'; "
            "frame-ancestors 'none'; "
            "object-src 'none'; "
            f"form-action 'self' {redir_origin}"
        )
        return HTMLResponse(
            _consent_page(
                str(client.get("client_name", "")),
                values_or_error,
                csrf_token,
                username=username,
            ),
            headers={"Content-Security-Policy": consent_csp, **_NO_STORE_HEADERS},
        )

    async def authorize_post(request: Request) -> Response:
        session_value = request.cookies.get(SESSION_COOKIE_NAME, "")
        username = _session_username(request)
        # Pre-auth-reachable endpoint (the browser may post here with only a
        # stale cookie): the form parse is capped on the streamed bytes with
        # multipart file parts banned (audit F-05).
        form, err = await _read_bounded_form(
            request,
            too_large=PlainTextResponse("Request body too large.", status_code=413),
            malformed=PlainTextResponse("Malformed form body.", status_code=400),
        )
        if err is not None:
            return err
        if username is None:
            # Preserve the validated OAuth authorize params across /login redirect
            # when an idle session expired on the consent card.
            _, values_or_err = _validate_authorize(form)
            if isinstance(values_or_err, dict):
                target = "/oauth/authorize?" + urlencode(values_or_err)
                return RedirectResponse(f"/login?next={quote(target, safe='')}", status_code=302)
            return RedirectResponse("/login", status_code=302)
        if not verify_csrf(session_value, _param(form, "csrf_token")):
            return PlainTextResponse("Invalid or missing CSRF token.", status_code=403)
        if not authorize_limiter.allow(f"{username}:{_client_ip(request)}"):
            return PlainTextResponse(
                "Too many authorization attempts; please wait before trying again.",
                status_code=429,
                headers={"Retry-After": "60", **_NO_STORE_HEADERS},
            )
        client, values_or_error = _validate_authorize(form)
        if client is None:
            return values_or_error
        values = values_or_error
        redirect_params: Dict[str, str] = {}
        if values["state"]:
            redirect_params["state"] = values["state"]
        if _param(form, "decision") != "allow":
            logger.info("OAuth consent denied by %r (client %r)", username, values["client_id"])
            redirect_params = {"error": "access_denied", **redirect_params}
        else:
            logger.info("OAuth consent granted by %r (client %r)", username, values["client_id"])
            code = store.issue_code(
                values["client_id"],
                values["redirect_uri"],
                username,
                values["scope"],
                values["code_challenge"],
            )
            redirect_params = {"code": code, **redirect_params}
        return RedirectResponse(
            _append_redirect_params(values["redirect_uri"], redirect_params),
            status_code=302,
            headers=_NO_STORE_HEADERS,
        )

    # -- token endpoint (PKCE codes and rotating refresh tokens) ----------------

    _TOKEN_NOT_VIEWABLE = (
        "MCP token not viewable; regenerate it in the portal, then reconnect"
    )

    async def token_endpoint(request: Request) -> JSONResponse:
        if not token_limiter.allow(_client_ip(request)):
            return JSONResponse(
                {"error": "invalid_request", "error_description": "rate limit exceeded"},
                status_code=429,
                headers={"Retry-After": "60", **_NO_STORE_HEADERS},
            )
        # Pre-auth endpoint (that is the point of OAuth): the form parse is
        # capped on the streamed bytes and multipart file parts are banned
        # before starlette can spool them (audit F-05).
        form, err = await _read_bounded_form(
            request,
            too_large=JSONResponse(
                {"error": "invalid_request", "error_description": "body too large"},
                status_code=413,
                headers=_NO_STORE_HEADERS,
            ),
            malformed=JSONResponse(
                {"error": "invalid_request", "error_description": "malformed form body"},
                status_code=400,
                headers=_NO_STORE_HEADERS,
            ),
        )
        if err is not None:
            return err
        grant_type = _param(form, "grant_type")
        if grant_type == "authorization_code":
            return await _token_authorization_code(form)
        if grant_type == "refresh_token":
            return await _token_refresh(form)
        # Audit F-13: every /oauth/token response (success AND error) is
        # no-store per RFC 6749 5.1 — token values must never land in a cache.
        return JSONResponse(
            {"error": "unsupported_grant_type"}, status_code=400, headers=_NO_STORE_HEADERS
        )

    async def _token_authorization_code(form: Mapping) -> JSONResponse:
        client_id = _param(form, "client_id")
        redeemed = store.redeem_code(
            _param(form, "code"),
            client_id,
            _param(form, "redirect_uri"),
            _param(form, "code_verifier"),
        )
        if redeemed is None:
            logger.warning("OAuth code redemption failed (client %r)", client_id)
            return JSONResponse(
                {"error": "invalid_grant"}, status_code=400, headers=_NO_STORE_HEADERS
            )
        username = redeemed["username"]
        # Audit F-02 + #15: codes postdate account creation and token/password
        # revocation epochs; web logout (sessions_invalid_before) must NOT
        # sever OAuth authorization flows.
        user = user_store.get_user(username)
        if user is None:
            cutoff = float("inf")
        else:
            cutoff = max(
                float(user.created_at or 0.0),
                float(user.tokens_invalid_before or 0.0),
            )
        if user is None or float(redeemed.get("created_at") or 0.0) < cutoff:
            logger.warning(
                "OAuth code redeemed for revoked user %r (client %r)", username, client_id
            )
            return JSONResponse(
                {
                    "error": "invalid_grant",
                    "error_description": "User session or token was revoked",
                },
                status_code=400,
                headers=_NO_STORE_HEADERS,
            )
        access_token, refresh_token, expires_in = await run_in_threadpool(
            store.issue_grant_tokens, username, client_id, redeemed["scope"]
        )
        logger.info("OAuth access token issued to client %r for %r", client_id, username)
        return JSONResponse(
            {
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": expires_in,
                "scope": redeemed["scope"],
                "refresh_token": refresh_token,
            },
            headers=_NO_STORE_HEADERS,
        )

    async def _token_refresh(form: Mapping) -> JSONResponse:
        client_id = _param(form, "client_id")
        raw_refresh = _param(form, "refresh_token")
        # Grant eviction BEFORE the rotation mints anything: the username
        # lives inside the hashed refresh record, so peeking it (without
        # consuming) resolves the account's revocation epochs — password
        # reset via sessions_invalid_before, token regeneration via
        # tokens_invalid_before, and (audit F-01) account recreation via the
        # created_at floor — and they become rotate_refresh's
        # min_created_at. rotate_refresh checks that bound BEFORE minting the
        # replacement, so a leaked grant that a password reset, token
        # regeneration, or account recreation already killed is refused while
        # persisting nothing new (no orphaned replacement refresh token).
        # Unknown account -> inf rejects outright; a client_id mismatch is
        # still caught inside rotate_refresh before the bound, burning the
        # presented token.
        epoch = float("inf")
        peeked = store.peek_refresh(raw_refresh)
        if peeked is not None and peeked.get("client_id") == client_id:
            user = user_store.get_user(peeked.get("username"))
            epoch = (
                float("inf")
                if user is None
                else max(
                    float(user.created_at or 0.0),
                    float(user.tokens_invalid_before or 0.0),
                )
            )
        # Audit F-14: the rotation (when it succeeds) fsyncs oauth_state.json;
        # run the synchronous store write in the threadpool so the event loop
        # never blocks on the disk.
        rotated = await run_in_threadpool(
            store.rotate_grant_tokens, raw_refresh, client_id, min_created_at=epoch
        )
        if rotated is not None:
            # Defense in depth: the same epoch gate re-checked after the
            # rotation, in case the account's epochs moved between the peek
            # and the rotate; rotate_grant_tokens burned the presented token.
            access_token, new_refresh, expires_in, record = rotated
            user = user_store.get_user(record["username"])
            if user is None or float(record.get("created_at", 0.0)) < max(
                float(user.created_at or 0.0),
                float(user.tokens_invalid_before or 0.0),
            ):
                # Revoke the just-minted grant if epochs moved concurrently.
                if record.get("grant_id"):
                    await run_in_threadpool(
                        store.revoke_grant, record["username"], record["grant_id"]
                    )
                rotated = None
        if rotated is None:
            logger.warning("OAuth refresh token rejected (client %r)", client_id)
            return JSONResponse(
                {"error": "invalid_grant"}, status_code=400, headers=_NO_STORE_HEADERS
            )
        access_token, new_refresh, expires_in, record = rotated
        username = record["username"]
        logger.info("OAuth refresh token rotated for %r (client %r)", username, client_id)
        return JSONResponse(
            {
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": expires_in,
                "scope": SCOPE,
                "refresh_token": new_refresh,
            },
            headers=_NO_STORE_HEADERS,
        )

    app.add_route(
        "/.well-known/oauth-protected-resource", protected_resource_metadata, methods=["GET"]
    )
    app.add_route(
        "/.well-known/oauth-authorization-server", authorization_server_metadata, methods=["GET"]
    )
    app.add_route("/register", dynamic_register, methods=["POST"])
    app.add_route("/oauth/authorize", authorize_get, methods=["GET"])
    app.add_route("/oauth/authorize", authorize_post, methods=["POST"])
    app.add_route("/oauth/token", token_endpoint, methods=["POST"])
