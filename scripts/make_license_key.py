"""
VENDOR TOOL - issues a NexusOrchestrator license key. Do NOT ship this file's private key to customers.

    python scripts/make_license_key.py --licensee ACME --expires 2027-12-31 --edition ENT
    python scripts/make_license_key.py --licensee ACME --expires never --edition ENT     (perpetual license)
    python scripts/make_license_key.py --licensee ACME --expires 2027-12-31 --verify     (also re-checks the key)

The private key is read from license_private.key in the project folder (or --key-file). It is git-ignored and
excluded by prepare_server_copy.ps1. BACK IT UP somewhere safe (password manager / secrets vault): if it is lost
you can no longer issue keys that existing installs accept. If it is ever leaked, generate a new pair, replace
PUBLIC_KEY_B64 in app/license.py, and ship a new build plus new keys to every customer.

Whoever can copy an UNPROTECTED key file can issue licenses for ever, so protect it with a passphrase once:

    python scripts/make_license_key.py --protect-key        (asks for a new passphrase twice, rewrites the file)

After that every use of this tool asks for the passphrase (or reads it from the environment variable named by
--passphrase-env, for automation). The passphrase is never taken from the command line. Better still, move
the key into AWS KMS (see licensing_service/README.md) and retire the file.
"""
import argparse
import getpass
import os
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives import serialization  # noqa: E402

from app import license as L  # noqa: E402


def _is_encrypted(pem: bytes) -> bool:
    return b"ENCRYPTED" in pem.split(b"\n", 1)[0] or b"Proc-Type: 4,ENCRYPTED" in pem


def _load_private_key(key_file: Path, passphrase_env: str):
    """Loads the signing key, asking for its passphrase when the file is protected. Returns (key, was_protected)."""
    pem = key_file.read_bytes()
    if not _is_encrypted(pem):
        return serialization.load_pem_private_key(pem, password=None), False
    passphrase = os.environ.get(passphrase_env or "", "") if passphrase_env else ""
    if not passphrase:
        passphrase = getpass.getpass(f"Passphrase for {key_file.name}: ")
    try:
        return serialization.load_pem_private_key(pem, password=passphrase.encode("utf-8")), True
    except ValueError:
        raise SystemExit("Wrong passphrase (or the key file is damaged).")


def _protect_key(key_file: Path, passphrase_env: str) -> int:
    """Rewrites the key file encrypted with a passphrase (PKCS#8, the strongest scheme the library offers)."""
    private, was_protected = _load_private_key(key_file, passphrase_env)
    first = getpass.getpass("New passphrase (12+ characters): ")
    if len(first) < 12:
        print("Passphrase too short: use at least 12 characters.", file=sys.stderr)
        return 2
    if first != getpass.getpass("Repeat the new passphrase: "):
        print("The two entries differ. Nothing was changed.", file=sys.stderr)
        return 2
    pem = private.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(first.encode("utf-8")))
    tmp = key_file.with_suffix(key_file.suffix + ".new")
    tmp.write_bytes(pem)
    # Prove the new file opens with the passphrase before it replaces the old one.
    serialization.load_pem_private_key(tmp.read_bytes(), password=first.encode("utf-8"))
    os.replace(tmp, key_file)
    print(f"{key_file} is now protected with {'the new' if was_protected else 'a'} passphrase.", file=sys.stderr)
    print("Store the passphrase in your password manager, separately from the key file. Older unprotected copies "
          "(backups, other machines) must be deleted or protected the same way.", file=sys.stderr)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Issue a NexusOrchestrator license key")
    ap.add_argument("--licensee", help="Customer short code, 2-12 letters/digits, e.g. ACME")
    ap.add_argument("--expires", help="Last valid day, YYYY-MM-DD, or the word never for a perpetual license")
    ap.add_argument("--edition", default="STD", choices=sorted(L.EDITIONS), help="STD or ENT")
    ap.add_argument("--key-file", default=str(ROOT / "license_private.key"))
    ap.add_argument("--passphrase-env", default="", help="Name of an environment variable holding the key file's passphrase (otherwise it is asked for)")
    ap.add_argument("--protect-key", action="store_true", help="Protect the key file with a passphrase (or change it), then exit")
    ap.add_argument("--verify", action="store_true", help="Verify the issued key with the public key built into the app")
    a = ap.parse_args()

    kf = Path(a.key_file)
    if not kf.exists():
        print(f"Private key not found: {kf}", file=sys.stderr)
        return 2
    if a.protect_key:
        return _protect_key(kf, a.passphrase_env)
    if not a.licensee or not a.expires:
        ap.error("--licensee and --expires are required to issue a key")
    private, protected = _load_private_key(kf, a.passphrase_env)
    if not protected:
        print(f"WARNING: {kf.name} is NOT passphrase-protected: anyone who copies the file can issue licenses. "
              "Run this tool once with --protect-key.", file=sys.stderr)
    expires = L.NEVER_EXPIRES if a.expires.strip().lower() == "never" else datetime.strptime(a.expires, "%Y-%m-%d").date()
    key = L.make_key(private, a.licensee, expires, a.edition)
    print(key)
    if a.verify:
        lic = L.parse_key(key)
        print(f"\nVerified: {lic.licensee} / {lic.edition_name} / valid through {'never (perpetual)' if lic.perpetual else lic.expires_on}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
