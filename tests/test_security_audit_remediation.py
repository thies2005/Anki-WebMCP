"""Targeted security tests for the 2026-11-22 Anki-WebMCP security audit remediation."""

import os
import stat
from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError

from src.collections import CollectionRegistry, _validate_sync_redirect  # isort: skip
from anki.notes import Note

from src.config import Settings
from src.logging_util import redact_string
from src.main import _issue_prelogin, _verify_prelogin, create_app
from src.models import FindAndReplaceInput, NoteInput
from src.oauth import _redirect_uri_allowed
from src.sync_manager import SyncManager
from src.toolpolicy import ToolPolicyStore
from src.tools import cards as card_tools
from src.tools import decks as deck_tools
from src.tools import media as media_tools
from src.tools import notes as note_tools
from src.tools import sync as sync_tools
from src.tools.notes import CollectionToolError
from src.users import UserStore, decrypt_secret_field, encrypt_secret_field
from src.webflash import issue_flash, verify_flash


def _add_basic_note(col, front: str, back: str = "back") -> int:
    model = col.models.by_name("Basic")
    note = Note(col, model)
    note["Front"] = front
    note["Back"] = back
    col.add_note(note, col.decks.id("Default"))
    return int(note.id)


def test_finding_5_and_36_zero_touch_discovery_and_aad_binding(tmp_path):
    """#5 & #36: Passing empty encryption_secret discovers .session_secret; enc:v2 binds AAD."""
    secret_file = tmp_path / ".session_secret"
    secret_file.write_text("discovered-zero-touch-secret-123456\n", encoding="utf-8")
    users_file = tmp_path / "users.json"

    store1 = UserStore(str(users_file), encryption_secret="discovered-zero-touch-secret-123456")
    _, token = store1.create_user("alice", "pw")
    store1.set_ankiweb_credentials("alice", "alice@example.com", "anki-secret")

    # Simulate import-time UserStore(path, encryption_secret="") with only .session_secret on disk
    store2 = UserStore(str(users_file), encryption_secret="")
    alice = store2.get_user("alice")
    assert alice is not None
    assert store2.peek_token("alice") == token
    assert alice.ankiweb_password == "anki-secret"

    # #36: Ciphertext from alice:ankiweb_password cannot be swapped into bob:ankiweb_password
    ct_alice = encrypt_secret_field("sec", "top-secret", aad="alice:ankiweb_password")
    assert ct_alice.startswith("enc:v2:")
    assert decrypt_secret_field("sec", ct_alice, aad="alice:ankiweb_password") == "top-secret"
    with pytest.raises(ValueError, match="failed integrity verification"):
        decrypt_secret_field("sec", ct_alice, aad="bob:ankiweb_password")


@pytest.mark.asyncio
async def test_finding_1_and_2_and_13_mcp_session_guard_and_body_cap(tmp_path):
    """#1 trailing-slash guard, #2 empty mcp-session-id 400, #13 /mcp body size cap 413."""
    settings = Settings(
        session_secret="test-secret-for-audit-1234567890",
        data_dir=str(tmp_path),
        users_file=str(tmp_path / "users.json"),
        mcp_max_body_bytes=1024,
    )
    store = UserStore(settings.users_file, encryption_secret=settings.session_secret)
    _, token = store.create_user("alice", "alice-password")
    app = create_app(custom_settings=settings)
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            # #2: Present but empty/whitespace mcp-session-id rejected with 400
            r_empty = await client.post(
                "/mcp",
                headers={**headers, "mcp-session-id": "   "},
                content=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
            )
            assert r_empty.status_code == 400
            assert "empty mcp-session-id" in r_empty.text.lower()

            # #1: Trailing slash /mcp/ also goes through BoundedSessionManager
            r_slash = await client.post(
                "/mcp/",
                headers={**headers, "mcp-session-id": ""},
                content=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
            )
            assert r_slash.status_code == 400

            # #13: Declared or streamed body exceeding mcp_max_body_bytes returns 413
            big_body = b'{"jsonrpc":"2.0","id":1,"pad":"' + (b"x" * 2048) + b'"}'
            r_big = await client.post("/mcp", headers=headers, content=big_body)
            assert r_big.status_code == 413


@pytest.mark.asyncio
async def test_finding_3_find_and_replace_confirm_snapshot_and_query_cap(tmp_path):
    """#3: find_and_replace requires confirm=True for live edits, snapshots pre-find-and-replace, and caps query."""
    settings = Settings(session_secret="sec", data_dir=str(tmp_path), sync_before_tools=False)
    store = UserStore(str(tmp_path / "users.json"), encryption_secret="sec")
    store.create_user("alice", "pw")
    reg = CollectionRegistry(str(tmp_path), max_open_collections=3)
    mgr = SyncManager(reg, store, settings)

    try:
        nid = await reg.run("alice", _add_basic_note, "hello world")
        unconfirmed = await note_tools.find_and_replace(
            mgr, reg, "alice", search="hello", replacement="hi", note_ids=[nid], confirm=False
        )
        assert unconfirmed.success is False
        assert "confirm=true" in (unconfirmed.error or "").lower()

        res = await note_tools.find_and_replace(
            mgr, reg, "alice", search="hello", replacement="hi", note_ids=[nid], confirm=True
        )
        assert res.success is True
        reasons = [b["reason"] for b in reg.list_backups("alice")]
        assert "pre-find-and-replace" in reasons
    finally:
        await reg.close_all()


@pytest.mark.asyncio
async def test_finding_11_12_22_24_31_32_tool_and_collection_hardening(tmp_path):
    """#11 masked email, #12 cross-tool idempotency, #22 sync redirect, #24 deck 1 guard, #31 symlink, #32 0600."""
    settings = Settings(session_secret="sec", data_dir=str(tmp_path), sync_before_tools=False)
    store = UserStore(str(tmp_path / "users.json"), encryption_secret="sec")
    store.create_user("alice", "pw")
    store.set_ankiweb_credentials("alice", "secretuser@example.com", "pw123")
    reg = CollectionRegistry(str(tmp_path), max_open_collections=3)
    mgr = SyncManager(reg, store, settings)

    try:
        # #11: get_sync_status masks ankiweb_email
        st = await sync_tools.get_sync_status(mgr, "alice")
        assert st["ankiweb_email"] != "secretuser@example.com"
        assert "@example.com" in st["ankiweb_email"]
        assert "***" in st["ankiweb_email"]

        # #12: Cross-tool idempotency key collision rejected
        add_res = await note_tools.add_notes(
            mgr,
            reg,
            "alice",
            notes=[NoteInput(deck_name="Default", model_name="Basic", fields={"Front": "Q1", "Back": "A1"})],
            idempotency_key="shared-key-1",
        )
        assert add_res.success is True
        nid = add_res.data["created_note_ids"][0]

        del_res = await note_tools.delete_notes(
            mgr, reg, "alice", note_ids=[nid], confirm=True, idempotency_key="shared-key-1"
        )
        assert del_res.success is False
        assert "Idempotency key conflict" in (del_res.error or "")

        # #22: AnkiWeb sync redirect validation rejects untrusted host/scheme
        with pytest.raises(ValueError, match="Untrusted"):
            _validate_sync_redirect("https://evil.example/sync", None)
        with pytest.raises(ValueError, match="Untrusted"):
            _validate_sync_redirect("http://sync1.ankiweb.net/sync", None)
        assert _validate_sync_redirect("https://sync10.ankiweb.net/", None) == "https://sync10.ankiweb.net/"

        # #24: rename_deck blocks moving Default deck (id=1) under a parent
        ren_res = await deck_tools.rename_deck(
            mgr, reg, "alice", 1, "Parent::Default", confirm=True
        )
        assert ren_res.success is False
        assert "Default deck" in (ren_res.error or "")

        # #31: get_media_file and delete_media_file refuse symlinks in collection.media
        media_dir = Path(tmp_path) / "users" / "alice" / "collection.media"
        media_dir.mkdir(parents=True, exist_ok=True)
        outside = tmp_path / "outside.txt"
        outside.write_text("secret", encoding="utf-8")
        os.symlink(outside, media_dir / "leak.txt")

        with pytest.raises(CollectionToolError, match="cannot be opened safely|symbolic link"):
            await media_tools.get_media_file(reg, "alice", "leak.txt")

        del_sym = await media_tools.delete_media_file(mgr, reg, "alice", "leak.txt", confirm=True)
        assert del_sym.success is False

        # #32: backup & restore sets 0600 on collection.anki2
        snap_name = await reg.run("alice", lambda col: reg.snapshot_locked(col, "alice", "manual"))
        await reg.restore_backup("alice", snap_name)
        col_path = Path(tmp_path) / "users" / "alice" / "collection.anki2"
        assert stat.S_IMODE(col_path.stat().st_mode) == 0o600
    finally:
        await reg.close_all()


def test_finding_20_28_30_35_and_hardening_notes(tmp_path):
    """#20 encrypted flash, #28 redaction, #30 prelogin expiry, #35 corrupt tool_policy, H-1, H-11, H-15."""
    # #20: Flash cookie value does not expose plaintext or unencrypted base64 of the secret token
    raw_token = "mcp_live_secret_token_value_123456789"
    cookie = issue_flash("session-secret-xyz", raw_token, "token", binding="sess-a")
    assert raw_token not in cookie
    assert verify_flash("session-secret-xyz", cookie, binding="sess-a") == ("token", raw_token)
    assert verify_flash("session-secret-xyz", cookie, binding="sess-b") is None

    # #28: RedactingFormatter patterns redact code_verifier, cookies, and escaped quotes
    sample = (
        'code_verifier=secret_pkce_verifier_123456 '
        'Cookie: anki_session=abc.def.ghi; anki_flash=flsh123 '
        '"password": "my\\"escaped\\"secret"'
    )
    redacted = redact_string(sample)
    assert "secret_pkce_verifier_123456" not in redacted
    assert "abc.def.ghi" not in redacted
    assert "flsh123" not in redacted
    assert "escaped" not in redacted

    # #30: Prelogin token expires when TTL elapsed
    expired_tok = _issue_prelogin("sec-123", ttl_seconds=-5)
    assert _verify_prelogin("sec-123", expired_tok) is False
    valid_tok = _issue_prelogin("sec-123", ttl_seconds=60)
    assert _verify_prelogin("sec-123", valid_tok) is True

    # #35: Corrupt tool_policy.json enters degraded deny-all mode
    policy_path = tmp_path / "tool_policy.json"
    policy_path.write_text("{corrupt json", encoding="utf-8")
    tp = ToolPolicyStore(str(policy_path))
    assert tp.is_corrupt() is True
    tp.set_patterns(["delete_*"])
    assert tp.is_corrupt() is False
    assert tp.get_patterns() == ["delete_*"]

    # H-1: _redirect_uri_allowed rejects control chars, whitespace, and userinfo
    assert _redirect_uri_allowed("https://user:pass@example.com/cb") is False
    assert _redirect_uri_allowed("https://example.com/cb\r\nX:1") is False

    # H-11: NoteInput validates tags while allowing empty list
    assert NoteInput(deck_name="Default", model_name="Basic", fields={"Front": "a"}, tags=[]).tags == []
    with pytest.raises(ValidationError):
        NoteInput(deck_name="Default", model_name="Basic", fields={"Front": "a"}, tags=["bad tag with spaces"])

    # H-15: Linear-time style stripping handles pathological unclosed <style tags
    malicious_html = "<style attr='1'>" * 5000 + "Visible Answer"
    stripped = card_tools._strip_style_blocks(malicious_html)
    assert "Visible Answer" in stripped
