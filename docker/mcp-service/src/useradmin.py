"""Recovery CLI for the user account store (forgot-password / account audit).

Minimal offline tool — the service itself has no "reset by email" path. Run it
inside the container so it sees the data volume (stop the service first, see
below; ``run --rm`` creates a throwaway container instead of exec'ing into the
stopped one):

    docker compose run --rm anki-mcp python -m src.useradmin list
    docker compose run --rm anki-mcp python -m src.useradmin reset-password alice
    docker compose run --rm anki-mcp python -m src.useradmin set-role alice admin

The store path comes from --users-file or the USERS_FILE environment variable,
defaulting to ${DATA_DIR}/users.json (or /data/users.json when DATA_DIR is unset).

IMPORTANT: stop the service first (``docker compose stop anki-mcp``). The
running service loads the store once at startup and writes its in-memory copy
back atomically on every account change, so external edits made while it runs
are invisible to it and will be overwritten by its next save. Start it again
with ``docker compose start anki-mcp``.
"""

import argparse
import getpass
import os
import sys

from src.users import MIN_PASSWORD_LENGTH, UserStore

DEFAULT_USERS_FILE = "/data/users.json"


def _resolve_encryption_secret(users_path: str) -> str:
    secret = os.getenv("DATA_ENCRYPTION_KEY", "").strip() or os.getenv("SESSION_SECRET", "").strip()
    if secret:
        return secret
    candidate_dirs = [os.path.dirname(os.path.abspath(users_path)) or "."]
    data_dir = os.getenv("DATA_DIR", "").strip() or "/data"
    abs_data_dir = os.path.abspath(data_dir)
    if abs_data_dir not in candidate_dirs:
        candidate_dirs.append(abs_data_dir)
    for directory in candidate_dirs:
        secret_file = os.path.join(directory, ".session_secret")
        try:
            with open(secret_file, encoding="utf-8") as f:
                val = f.read().strip()
                if val:
                    return val
        except OSError:
            continue
    return ""


def _open_store(args: argparse.Namespace, *, mutating: bool = False) -> UserStore:
    data_dir = os.getenv("DATA_DIR", "").strip()
    path = (
        args.users_file
        or os.getenv("USERS_FILE", "").strip()
        or os.path.join(data_dir or "/data", "users.json")
    )
    bootstrap_path = (
        os.path.join(data_dir, "initial-admin-password.txt") if data_dir else None
    )
    secret = _resolve_encryption_secret(path)
    if mutating and not secret and os.path.exists(path):
        print(
            f"WARNING: no encryption secret found (DATA_ENCRYPTION_KEY, SESSION_SECRET, "
            f"or .session_secret); modifying {path!r} without at-rest encryption.",
            file=sys.stderr,
        )
    try:
        return UserStore(
            path,
            encryption_secret=secret,
            bootstrap_credentials_path=bootstrap_path,
            require_encryption=bool(secret),
        )
    except (OSError, ValueError) as e:
        # A missing file yields an empty store instead of raising; a corrupt or
        # unreadable one raises — for an auth store that must be loud, and here
        # it almost certainly means a wrong path or a damaged volume.
        print(f"ERROR: cannot open user store at {path!r}: {e}", file=sys.stderr)
        raise SystemExit(1)


def cmd_list(args: argparse.Namespace) -> int:
    store = _open_store(args, mutating=False)
    users = sorted(store.list_users(), key=lambda u: u.username)
    if not users:
        print(f"No accounts found in {store.file_path} (a missing file reads as an empty store).")
        return 0
    print(f"{len(users)} account(s) in {store.file_path}:")
    for user in users:
        line = f"  {user.username}  role={user.role}"
        if not user.token_plaintext:
            line += "  (legacy record: portal cannot show token until regenerated)"
        print(line)
    return 0


def cmd_reset_password(args: argparse.Namespace) -> int:
    store = _open_store(args, mutating=True)
    if args.username not in {u.username for u in store.list_users()}:
        print(f"ERROR: unknown username: {args.username!r}", file=sys.stderr)
        return 1
    new_password = getpass.getpass(f"New password for {args.username!r}: ")
    if not new_password:
        print("ERROR: password must not be empty.", file=sys.stderr)
        return 1
    if not new_password.strip() or len(new_password) < MIN_PASSWORD_LENGTH:
        print(
            f"ERROR: password must be at least {MIN_PASSWORD_LENGTH} characters and not whitespace-only.",
            file=sys.stderr,
        )
        return 1
    confirm = getpass.getpass("Confirm new password: ")
    if new_password != confirm:
        print("ERROR: passwords do not match.", file=sys.stderr)
        return 1
    try:
        store.set_password(args.username, new_password)
    except ValueError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    # The password change bumps the user's sessions_invalid_before epoch, so
    # once the service restarts and reloads the store (this CLI must run with
    # the service stopped) web sessions issued before the reset stop
    # authenticating. Start the service again with: docker compose start anki-mcp
    print(f"Password updated for {args.username!r}.")
    return 0


def cmd_set_role(args: argparse.Namespace) -> int:
    store = _open_store(args, mutating=True)
    if args.role not in ("admin", "user"):
        print(f"ERROR: role must be 'admin' or 'user', got {args.role!r}.", file=sys.stderr)
        return 1
    users = store.list_users()
    if args.username not in {u.username for u in users}:
        print(f"ERROR: unknown username: {args.username!r}", file=sys.stderr)
        return 1
    if args.role != "admin" and not any(
        u.role == "admin" and u.username != args.username for u in users
    ):
        print(
            f"ERROR: cannot demote {args.username!r}: it is the last admin account. "
            "Promote another account to admin first.",
            file=sys.stderr,
        )
        return 1
    store.set_role(args.username, args.role)
    print(f"Role of {args.username!r} set to {args.role}.")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m src.useradmin",
        description="Offline recovery CLI for the Anki MCP user store.",
    )
    parser.add_argument(
        "--users-file",
        default="",
        help="Path to users.json (default: USERS_FILE env var, else ${DATA_DIR}/users.json or /data/users.json).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("list", help="List all accounts and their roles.")

    p_reset = sub.add_parser("reset-password", help="Set a new password for an account.")
    p_reset.add_argument("username", help="Account to update.")

    p_role = sub.add_parser(
        "set-role", help="Set an account's role (admin|user) — the lockout recovery path."
    )
    p_role.add_argument("username", help="Account to update.")
    p_role.add_argument("role", choices=["admin", "user"], help="New role.")

    args = parser.parse_args(argv)
    if args.command == "list":
        return cmd_list(args)
    if args.command == "reset-password":
        return cmd_reset_password(args)
    return cmd_set_role(args)


if __name__ == "__main__":
    raise SystemExit(main())
