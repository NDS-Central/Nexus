"""
Administrator's tool for the credential vault's master key. Run it on the server, from the install folder:

    python -m app.vault_admin check        Is the configured key the one this database's vault needs? Changes nothing.
    python -m app.vault_admin export-key   Print the master key once, to put in escrow (a password vault).
    python -m app.vault_admin rotate-key   Move every stored secret to a new master key.

Why export-key exists: on Windows the key in .env or .master.key is wrapped by DPAPI for this one server.
Backing up that wrapped value backs up nothing: on a rebuilt server it cannot be opened, and every stored
credential is lost. The value this prints is the key itself. Set it as ENCRYPTION_MASTER_KEY on a new server
(then run `check`) and the vault opens.

How rotate-key works:
  - Key kept in the .master.key file: a new key is written beside the old one, every stored secret is
    re-encrypted under it in one database transaction, and only then does the new key take the old one's
    place. The old key is kept as .master.key.retired.<id>, so a database backup taken before the rotation
    can still be read. If anything stops half-way, both keys stay accepted and running the command again
    finishes the job.
  - Key supplied in ENCRYPTION_MASTER_KEY (.env, Secret Manager): this program cannot change that value. Put
    the NEW key in ENCRYPTION_MASTER_KEY and the OLD one in ENCRYPTION_MASTER_KEY_PREVIOUS, restart the
    service, then run rotate-key: it moves every stored secret to the new key, after which the PREVIOUS
    setting can be removed. (`rotate-key --generate` prints a suitable new key.)

Stop the service before rotate-key on a file-based key if you can; a running server notices the new key the
first time it meets a secret encrypted under it.
"""
from __future__ import annotations

import base64
import getpass
import secrets
import sys


def _session():
    from app.database import SessionLocal
    return SessionLocal()


def cmd_check() -> int:
    from app.vault import VaultKeyError, assert_vault_key_usable, vault_crypto
    db = _session()
    try:
        summary = assert_vault_key_usable(db, allow_generate=False, rekey=False, record=False)
    except VaultKeyError as exc:
        print("NOT OK: " + str(exc))
        return 2
    finally:
        db.close()
    print("OK: the configured master key is the one this database's vault uses.")
    print(f"    key id            : {summary['key_id']}")
    print(f"    protection        : {vault_crypto.key_protection_mode}")
    others = [k for k in summary["accepted_key_ids"] if k != summary["key_id"]]
    if others:
        print(f"    also accepted     : {', '.join(others)} (earlier keys, for reading only)")
    return 0


def cmd_export_key() -> int:
    from app.database import get_db_context
    from app.security import log_audit_event
    from app.vault import VaultKeyError, vault_crypto
    try:
        text = vault_crypto.export_text()
    except VaultKeyError as exc:
        print("NOT OK: " + str(exc))
        return 2
    except Exception as exc:
        print(f"NOT OK: the master key could not be read: {exc}")
        return 2
    try:
        with get_db_context() as db:
            log_audit_event(db, None, "MASTER_KEY_EXPORTED", "system", "encryption_master_key",
                            f"Master key {vault_crypto.current_key_id} printed for escrow by OS account "
                            f"'{getpass.getuser()}' (python -m app.vault_admin export-key)",
                            commit=False, actor_name=f"os:{getpass.getuser()}"[:120])
    except Exception as exc:
        print(f"(The export could not be written to the audit trail: {exc})", file=sys.stderr)
    print("Vault master key (key id " + vault_crypto.current_key_id + "). This is the key itself, not a wrapped copy:")
    print()
    print("    " + text)
    print()
    print("Store it in your password vault now and clear this screen. To restore on another server, set")
    print("ENCRYPTION_MASTER_KEY to this value in that server's .env, then run: python -m app.vault_admin check")
    return 0


def cmd_rotate_key(generate_only: bool) -> int:
    from app.config import settings
    from app.vault import VaultKeyError, assert_vault_key_usable, vault_crypto

    if generate_only:
        print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii"))
        return 0

    db = _session()
    try:
        # Prove the present key first: never rotate away from a key that cannot read what is stored.
        assert_vault_key_usable(db, allow_generate=False, rekey=False, record=False)
        env_key = bool((settings.ENCRYPTION_MASTER_KEY or "").strip())
        if not env_key:
            new_kid = vault_crypto.begin_file_rotation()
            print(f"New master key {new_kid} created beside the current key file.")
        summary = assert_vault_key_usable(db, allow_generate=False, rekey=True)
    except VaultKeyError as exc:
        db.rollback()
        print("NOT OK: " + str(exc))
        return 2
    finally:
        db.close()

    moved, left = summary.get("rekeyed", 0), summary.get("unreadable", 0)
    print(f"Every readable stored secret is now under master key {summary['key_id']} "
          f"({moved} re-encrypted, {summary.get('bound', 0)} tied to their records).")
    if left:
        print(f"WARNING: {left} stored value(s) could not be read with any configured key and were left as they "
              "were. The old key has NOT been retired; find the key they need, or re-enter those credentials, "
              "and run rotate-key again.")
        return 1
    if env_key:
        if (settings.ENCRYPTION_MASTER_KEY_PREVIOUS or "").strip():
            print("ENCRYPTION_MASTER_KEY_PREVIOUS is no longer needed for this database; remove it once any "
                  "database backups that still need the old key have aged out.")
        elif not moved:
            print("Nothing needed moving. To change the key: put the new key in ENCRYPTION_MASTER_KEY and the old "
                  "one in ENCRYPTION_MASTER_KEY_PREVIOUS, restart the service, and run rotate-key again.")
    else:
        print("The old key file was kept as .master.key.retired.<id> so earlier database backups stay readable.")
    print("Now run `python -m app.vault_admin export-key` and put the NEW key in escrow.")
    return 0


def main(argv) -> int:
    command = argv[0] if argv else ""
    if command == "check":
        return cmd_check()
    if command == "export-key":
        return cmd_export_key()
    if command == "rotate-key":
        return cmd_rotate_key("--generate" in argv[1:])
    print(__doc__)
    return 64


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
