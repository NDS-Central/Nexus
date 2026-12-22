"""
The credential vault's cryptography and key handling.

Stored secrets use envelope encryption: each value gets its own random 256-bit data key (AES-256-GCM), and that
data key is wrapped by a key-encryption key derived (HKDF-SHA512) from the master key.

What the current format ("v3") adds over the earlier one ("v2", still readable):
  - a key id, so several master keys can be accepted at once and the vault can be moved to a new key
    (`python -m app.vault_admin rotate-key`) instead of a changed key making every secret unreadable;
  - the record a value belongs to, authenticated with the ciphertext. A value copied into another row (by
    someone who can write to the database but does not hold the key) no longer decrypts there.

The master key itself:
  - is never silently replaced. When the database already holds encrypted values, or a key-check value, and
    the key is missing or is a different key, the application stops with a message instead of generating a
    new key over secrets it could then never read (`assert_vault_key_usable`);
  - is written atomically and readable only by the service account (app/secret_files.py);
  - can be printed once for escrow (`python -m app.vault_admin export-key`): the DPAPI-wrapped value in .env or
    .master.key is tied to one Windows server and is not a backup.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from app import secret_files
from app.config import settings
from app.secret_files import DPAPI_PREFIX, IS_WINDOWS, b64u_decode as _b64u_decode, b64u_encode as _b64u_encode

logger = logging.getLogger("scheduler.security")

ENVELOPE_PREFIX = "v2:aes256gcm:"       # earlier format: no key id, not tied to a record
ENVELOPE_V3_PREFIX = "v3:aes256gcm:"
PBKDF2_ITERATIONS = 600_000
KEY_CHECK_STATE_KEY = "vault_key_check"
PLAIN_LICENSE_PREFIX = "nxo-plain:"

_KEK_WRAP_AAD = b"nexus:v2:aes256gcm:kek-wrap"
_PAYLOAD_AAD = b"nexus:v2:aes256gcm:payload"
_MISMATCH_TOKEN = ENVELOPE_V3_PREFIX + "!belongs-to-another-record"


class VaultKeyError(RuntimeError):
    """The master key is missing, unreadable, or not the key the stored secrets were encrypted with."""


@dataclass
class _VaultKey:
    kid: str
    kek_bytes: bytes
    aesgcm: AESGCM
    fernet: Fernet
    label: str
    export_text: str   # what to put in ENCRYPTION_MASTER_KEY on another server to get this same key

    @property
    def check_value(self) -> str:
        """Proves which key this is without revealing it (stored in system_state)."""
        return hashlib.sha256(b"nexus-vault-key-check:" + self.kek_bytes).hexdigest()[:32]


def dpapi_protect_bytes(raw_bytes: bytes, user_scope: Optional[bool] = None) -> str:
    """Wraps master-key bytes with Windows DPAPI: machine scope ('dpapi:') or, when asked, user scope ('dpapiu:')."""
    return secret_files.dpapi_protect(raw_bytes, user_scope=bool(user_scope))


def dpapi_unprotect_bytes(token: str) -> bytes:
    return secret_files.dpapi_unprotect(token)


def credential_context(credential_id: Any, column: str) -> str:
    return f"credential:{credential_id}:{column}"


def _split_keys(raw: str) -> List[str]:
    return [part.strip() for part in (raw or "").replace("\n", ";").split(";") if part.strip()]


class CredentialVaultCrypto:
    """
    Authenticated envelope encryption for secrets stored at rest:
      - Cipher        : AES-256-GCM (NIST SP 800-38D)
      - Architecture  : per-secret random 256-bit data key + 96-bit nonce, wrapped by a 256-bit key-encryption
                        key derived via HKDF-SHA512 from the master key.
      - Keys          : a current master key plus any earlier ones still accepted for reading; every stored
                        value names the key that wrapped it.
      - Compatibility : reads the earlier v2 envelope and legacy v1 Fernet tokens ('gAAAAA...').
    """

    def __init__(self):
        self._keys: Dict[str, _VaultKey] = {}
        self._current: Optional[_VaultKey] = None
        self._key_protection_mode: str = "Uninitialized"
        self._pending_promotion: bool = False
        self._old_file_kid: Optional[str] = None

    # -- compatibility with code that looked at the old attributes ------------------------------------------
    @property
    def _kek_aesgcm(self) -> Optional[AESGCM]:
        return self._current.aesgcm if self._current else None

    @property
    def _legacy_fernet(self) -> Optional[Fernet]:
        return self._current.fernet if self._current else None

    def reset_cache(self) -> None:
        self._keys = {}
        self._current = None
        self._key_protection_mode = "Uninitialized"
        self._pending_promotion = False
        self._old_file_kid = None

    @property
    def key_protection_mode(self) -> str:
        self._ensure_initialized()
        return self._key_protection_mode

    @property
    def current_key_id(self) -> str:
        self._ensure_initialized()
        assert self._current is not None
        return self._current.kid

    @property
    def accepted_key_ids(self) -> List[str]:
        self._ensure_initialized()
        return sorted(self._keys)

    # -- key material ----------------------------------------------------------------------------------------
    def _parse_master_material(self, raw_str: str, source_label: str) -> Tuple[bytes, bytes, str, str]:
        """
        Returns (master_32_bytes, fernet_b64_key_44_bytes, protection_mode_description, export_text).
        Preserves exact compatibility with existing 44-char Fernet base64 keys while feeding full 256-bit
        entropy into HKDF-SHA512 for AES-256-GCM envelope encryption.
        """
        cleaned = raw_str.strip()
        wrapped = ""
        if secret_files.is_dpapi_token(cleaned):
            unwrapped = dpapi_unprotect_bytes(cleaned)
            wrapped = "Windows DPAPI, service account only" if secret_files.is_user_scope_token(cleaned) else "Windows DPAPI"
            if len(unwrapped) == 32:
                b64 = base64.urlsafe_b64encode(unwrapped)
                return unwrapped, b64, f"{wrapped} ({source_label})", b64.decode("ascii")
            cleaned = unwrapped.decode("utf-8").strip()

        try:
            Fernet(cleaned.encode("utf-8"))
            raw_32 = base64.urlsafe_b64decode(cleaned.encode("utf-8"))
            mode = f"{wrapped} ({source_label})" if wrapped else f"{source_label} (256-bit Master Key)"
            return raw_32, cleaned.encode("utf-8"), mode, cleaned
        except Exception:
            # Arbitrary passphrase -> 256-bit key via PBKDF2-HMAC-SHA512 (legacy 200k SHA-256 kept for v1 Fernet).
            from app.config import INSECURE_PLACEHOLDERS
            if cleaned.lower() in INSECURE_PLACEHOLDERS or cleaned.lower().startswith(("change-this", "changeme", "your-")):
                raise VaultKeyError(f"The master key from {source_label} is a placeholder, not a secret. Set a random "
                                    "value (python -m app.vault_admin export-key shows the format) before the vault can be used.")
            if len(cleaned) < 16:
                logger.warning("The master key from %s is a short passphrase (%d characters); use at least 16 random "
                               "characters, or a 32-byte key.", source_label, len(cleaned))
            legacy_kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=b"nexus-orchestrator-vault-kdf-salt",
                                    iterations=200_000)
            legacy_b64 = base64.urlsafe_b64encode(legacy_kdf.derive(cleaned.encode("utf-8")))
            v2_kdf = PBKDF2HMAC(algorithm=hashes.SHA512(), length=32, salt=b"nexus-orchestrator-vault-kdf-v2-sha512",
                                iterations=PBKDF2_ITERATIONS)
            master_32 = v2_kdf.derive(cleaned.encode("utf-8"))
            mode = f"{wrapped} ({source_label})" if wrapped else f"{source_label} (PBKDF2-SHA512 Derived)"
            return master_32, legacy_b64, mode, cleaned

    @staticmethod
    def _build_key(master_32: bytes, legacy_b64: bytes, label: str, export_text: str) -> _VaultKey:
        hkdf = HKDF(algorithm=hashes.SHA512(), length=32, salt=b"nexus-orchestrator-hkdf-sha512-salt-v2",
                    info=b"nexus-orchestrator-vault-kek-aes256gcm-v2")
        kek_bytes = hkdf.derive(master_32)
        kid = hashlib.sha256(b"nexus-vault-key-id:" + master_32).hexdigest()[:12]
        return _VaultKey(kid, kek_bytes, AESGCM(kek_bytes), Fernet(legacy_b64), label, export_text)

    def _key_from_text(self, text: str, label: str) -> _VaultKey:
        master_32, legacy_b64, mode, export_text = self._parse_master_material(text, label)
        return self._build_key(master_32, legacy_b64, mode, export_text)

    @staticmethod
    def _next_key_file() -> Path:
        key_file = Path(settings.MASTER_KEY_FILE)
        return key_file.with_name(key_file.name + ".next")

    @staticmethod
    def _retired_key_files() -> List[Path]:
        key_file = Path(settings.MASTER_KEY_FILE)
        try:
            return sorted(key_file.parent.glob(key_file.name + ".retired.*"))
        except OSError:
            return []

    @staticmethod
    def _ciphertext_exists() -> bool:
        """True when the database already holds something only an existing master key can read."""
        try:
            from sqlalchemy import or_
            from app.database import SessionLocal
            from app.models import Credential, LicenseKey, SystemState
            db = SessionLocal()
            try:
                if db.query(SystemState).filter(SystemState.key == KEY_CHECK_STATE_KEY).first():
                    return True
                if db.query(Credential.id).filter(
                    or_(Credential.encrypted_secret.isnot(None), Credential.encrypted_extra.isnot(None))
                ).first():
                    return True
                return bool(db.query(LicenseKey.id).filter(~LicenseKey.encrypted_key.like(PLAIN_LICENSE_PREFIX + "%")).first())
            finally:
                db.close()
        except Exception:
            return False   # no database yet (first start, or a tool that never touches it)

    def _ensure_initialized(self, allow_generate: bool = True) -> None:
        if self._current is not None:
            return

        keys: Dict[str, _VaultKey] = {}
        key_file = Path(settings.MASTER_KEY_FILE)
        next_file = self._next_key_file()
        raw_env_key = (settings.ENCRYPTION_MASTER_KEY or "").strip()
        pending = False
        old_file_kid: Optional[str] = None

        if raw_env_key:
            current = self._key_from_text(raw_env_key, "ENV Master Key")
        elif key_file.exists() or next_file.exists():
            if not key_file.exists():
                # A key rotation was interrupted between its last two steps: the new key is the only one left.
                os.replace(next_file, key_file)
            stored_text = key_file.read_text(encoding="utf-8").strip()
            current = self._key_from_text(stored_text, ".master.key")
            if IS_WINDOWS and secret_files.is_legacy_entropy_token(stored_text):
                # Migration: a key wrapped with the old hard-coded entropy is re-wrapped (same scope) with a
                # random per-install value stored in the token. The key itself is unchanged.
                try:
                    secret_files.write_secret_file(key_file, dpapi_protect_bytes(
                        secret_files.dpapi_unprotect(stored_text),
                        user_scope=secret_files.is_user_scope_token(stored_text)))
                    logger.info("Re-wrapped .master.key with per-install DPAPI entropy.")
                except Exception as dp_err:
                    logger.warning(f"Could not re-wrap .master.key with per-install DPAPI entropy: {dp_err}")
            if IS_WINDOWS and not secret_files.is_dpapi_token(stored_text):
                # A plaintext key file on Windows is wrapped where it lies (machine scope: any process on this
                # server could already read the plaintext, so nothing is lost by it).
                try:
                    secret_files.write_secret_file(key_file, dpapi_protect_bytes(stored_text.encode("utf-8")))
                    current.label = "Windows DPAPI (.master.key)"
                    logger.info("Upgraded on-disk .master.key to Windows DPAPI protection.")
                except Exception as dp_err:
                    logger.warning(f"Could not apply Windows DPAPI wrapper to .master.key: {dp_err}")
            if next_file.exists():
                # A rotation was started and not finished: the database may be under either key. Read with
                # both, write with the new one; rekey_vault_records() finishes the move and retires the old.
                keys[current.kid] = current
                old_file_kid = current.kid
                current = self._key_from_text(next_file.read_text(encoding="utf-8").strip(), ".master.key (new)")
                pending = True
        else:
            if not allow_generate or self._ciphertext_exists():
                raise VaultKeyError(
                    "The credential vault's master key is missing: ENCRYPTION_MASTER_KEY is not set and "
                    f"{key_file} does not exist, but this database already holds encrypted secrets. A new key "
                    "would leave every one of them unreadable, so none was generated. Restore the key (the "
                    "value escrowed with `python -m app.vault_admin export-key`, set as ENCRYPTION_MASTER_KEY, "
                    "or the original .master.key file on the original server) and start again."
                )
            raw_32 = secrets.token_bytes(32)
            legacy_b64 = base64.urlsafe_b64encode(raw_32)
            if IS_WINDOWS:
                secret_files.write_secret_file(key_file, dpapi_protect_bytes(legacy_b64))
                mode = "Windows DPAPI (.master.key)"
            else:
                secret_files.write_secret_file(key_file, legacy_b64)
                mode = "Local Keyring (.master.key 0600)"
            current = self._build_key(raw_32, legacy_b64, mode, legacy_b64.decode("ascii"))
            logger.warning(
                "Generated a new 256-bit Credential Vault master key (%s) at %s. It exists only on this server: "
                "run `python -m app.vault_admin export-key` and escrow the value, or the vault cannot be "
                "recovered after a rebuild.", mode, key_file,
            )

        keys[current.kid] = current
        for n, text in enumerate(_split_keys(settings.ENCRYPTION_MASTER_KEY_PREVIOUS), start=1):
            try:
                old = self._key_from_text(text, f"previous key {n}")
                keys.setdefault(old.kid, old)
            except Exception as exc:
                logger.warning("ENCRYPTION_MASTER_KEY_PREVIOUS entry %d could not be read: %s", n, exc)
        for retired in self._retired_key_files():
            try:
                old = self._key_from_text(retired.read_text(encoding="utf-8").strip(), retired.name)
                keys.setdefault(old.kid, old)
            except Exception as exc:
                logger.warning("Retired master key file %s could not be read: %s", retired.name, exc)

        self._keys = keys
        self._current = current
        self._key_protection_mode = current.label
        self._pending_promotion = pending
        self._old_file_kid = old_file_kid

    # -- envelopes -------------------------------------------------------------------------------------------
    def is_current_format(self, ciphertext: Optional[str]) -> bool:
        """True for a value in the current format under the current key (nothing to upgrade)."""
        if not ciphertext or not ciphertext.startswith(ENVELOPE_V3_PREFIX):
            return False
        self._ensure_initialized()
        assert self._current is not None
        return ciphertext[len(ENVELOPE_V3_PREFIX):].split(".", 1)[0] == self._current.kid

    @staticmethod
    def token_key_id(ciphertext: Optional[str]) -> Optional[str]:
        if ciphertext and ciphertext.startswith(ENVELOPE_V3_PREFIX):
            return ciphertext[len(ENVELOPE_V3_PREFIX):].split(".", 1)[0]
        return None

    @staticmethod
    def token_context(ciphertext: Optional[str]) -> Optional[str]:
        """The record a v3 value says it belongs to ('' = not tied to one); None for older formats."""
        if not ciphertext or not ciphertext.startswith(ENVELOPE_V3_PREFIX):
            return None
        parts = ciphertext[len(ENVELOPE_V3_PREFIX):].split(".")
        if len(parts) != 6:
            return None
        try:
            return _b64u_decode(parts[5]).decode("utf-8") if parts[5] else ""
        except Exception:
            return None

    def encrypt_secret(self, plaintext: Optional[str], context: Optional[str] = None) -> Optional[str]:
        """
        Encrypts a secret. `context` names the record and column the value is stored in
        (credential_context(id, "secret")); it is authenticated with the ciphertext, so the value only decrypts
        where it was put.
        """
        if plaintext is None or plaintext == "":
            return None
        self._ensure_initialized()
        key = self._current
        assert key is not None
        ctx = (context or "").encode("utf-8")

        dek = secrets.token_bytes(32)
        data_nonce = secrets.token_bytes(12)
        wrap_nonce = secrets.token_bytes(12)
        data_cipher = AESGCM(dek).encrypt(data_nonce, plaintext.encode("utf-8"), b"nexus:v3:payload:" + ctx)
        wrapped_dek = key.aesgcm.encrypt(wrap_nonce, dek, b"nexus:v3:kek-wrap:" + key.kid.encode("ascii") + b":" + ctx)
        return (
            f"{ENVELOPE_V3_PREFIX}{key.kid}."
            f"{_b64u_encode(wrap_nonce)}.{_b64u_encode(wrapped_dek)}."
            f"{_b64u_encode(data_nonce)}.{_b64u_encode(data_cipher)}.{_b64u_encode(ctx)}"
        )

    def _key_for(self, kid: str) -> Optional[_VaultKey]:
        key = self._keys.get(kid)
        if key is None:
            # Another process may have rotated the key since this one loaded it.
            self.reset_cache()
            self._ensure_initialized()
            key = self._keys.get(kid)
        return key

    def decrypt_secret(self, ciphertext: Optional[str], context: Optional[str] = None) -> Optional[str]:
        """Decrypts a stored value. With `context`, also requires that the value was encrypted for that record."""
        if not ciphertext:
            return None
        self._ensure_initialized()

        if ciphertext.startswith(ENVELOPE_V3_PREFIX):
            parts = ciphertext[len(ENVELOPE_V3_PREFIX):].split(".")
            if len(parts) != 6:
                raise ValueError("This stored secret belongs to a different record, or is damaged; it was not decrypted.")
            try:
                ctx = _b64u_decode(parts[5]) if parts[5] else b""
                if context is not None and ctx and ctx.decode("utf-8") != context:
                    raise ValueError("This stored secret belongs to a different record; it was not decrypted.")
                key = self._key_for(parts[0])
                if key is None:
                    raise ValueError(f"No master key with id {parts[0]} is configured.")
                dek = key.aesgcm.decrypt(_b64u_decode(parts[1]), _b64u_decode(parts[2]),
                                         b"nexus:v3:kek-wrap:" + parts[0].encode("ascii") + b":" + ctx)
                return AESGCM(dek).decrypt(_b64u_decode(parts[3]), _b64u_decode(parts[4]),
                                           b"nexus:v3:payload:" + ctx).decode("utf-8")
            except ValueError:
                raise
            except Exception as exc:
                logger.debug("AES-256-GCM authentication or decryption failed (tampered ciphertext or wrong master key).")
                raise ValueError("Unable to authenticate/decrypt secret with current encryption master key.") from exc

        if ciphertext.startswith(ENVELOPE_PREFIX):
            parts = ciphertext[len(ENVELOPE_PREFIX):].split(".")
            if len(parts) != 4:
                raise ValueError("Malformed AES-256-GCM envelope token.")
            try:
                wrap_nonce, wrapped_dek = _b64u_decode(parts[0]), _b64u_decode(parts[1])
                data_nonce, data_cipher = _b64u_decode(parts[2]), _b64u_decode(parts[3])
            except Exception as exc:
                raise ValueError("Malformed AES-256-GCM envelope token.") from exc
            for key in self._ordered_keys():
                try:
                    dek = key.aesgcm.decrypt(wrap_nonce, wrapped_dek, _KEK_WRAP_AAD)
                    return AESGCM(dek).decrypt(data_nonce, data_cipher, _PAYLOAD_AAD).decode("utf-8")
                except Exception:
                    continue
            logger.debug("AES-256-GCM authentication or decryption failed (tampered ciphertext or wrong master key).")
            raise ValueError("Unable to authenticate/decrypt secret with current encryption master key.")

        # Legacy v1 Fernet token ('gAAAAA...')
        for key in self._ordered_keys():
            try:
                return key.fernet.decrypt(ciphertext.encode("utf-8")).decode("utf-8")
            except InvalidToken:
                continue
        logger.debug("Failed to decrypt legacy Fernet secret: Invalid master key or corrupted token.")
        raise ValueError("Unable to decrypt secret with current encryption master key.")

    def _ordered_keys(self) -> List[_VaultKey]:
        assert self._current is not None
        return [self._current] + [k for k in self._keys.values() if k is not self._current]

    def encrypt_json(self, data: Optional[dict], context: Optional[str] = None) -> Optional[str]:
        if not data:
            return None
        return self.encrypt_secret(json.dumps(data), context)

    def decrypt_json(self, ciphertext: Optional[str], context: Optional[str] = None, strict: bool = False) -> dict:
        """
        The stored settings as a dict. A value that cannot be decrypted always raises ValueError. One that
        decrypts but is not a JSON object gives {} unless strict=True, which callers that are about to write
        the settings back must use: merging into {} would silently throw the stored settings away.
        """
        if not ciphertext:
            return {}
        raw = self.decrypt_secret(ciphertext, context)
        if not raw:
            return {}
        try:
            parsed = json.loads(raw)
        except Exception as exc:
            if strict:
                raise ValueError("The stored settings are not readable (not valid JSON).") from exc
            return {}
        if not isinstance(parsed, dict):
            if strict:
                raise ValueError("The stored settings are not readable (not a JSON object).")
            return {}
        return parsed

    # -- key lifecycle ---------------------------------------------------------------------------------------
    def export_text(self) -> str:
        """The value to keep in escrow: set as ENCRYPTION_MASTER_KEY on any server, it yields this same key."""
        self._ensure_initialized(allow_generate=False)
        assert self._current is not None
        return self._current.export_text

    def begin_file_rotation(self) -> str:
        """
        Creates a new master key next to the current key file (as .master.key.next) and starts using it for
        writing, while the old key stays accepted for reading. Returns the new key id. The caller then
        re-encrypts everything (rekey_vault_records), which also retires the old file.
        """
        self._ensure_initialized(allow_generate=False)
        if (settings.ENCRYPTION_MASTER_KEY or "").strip():
            raise VaultKeyError(
                "The master key comes from ENCRYPTION_MASTER_KEY, which this program cannot change. Put the new "
                "key in ENCRYPTION_MASTER_KEY and the old one in ENCRYPTION_MASTER_KEY_PREVIOUS, restart, then "
                "run rotate-key again to move every stored secret to the new key."
            )
        if self._pending_promotion:
            assert self._current is not None
            return self._current.kid
        legacy_b64 = base64.urlsafe_b64encode(secrets.token_bytes(32))
        user_scope = secret_files.is_user_scope_token(Path(settings.MASTER_KEY_FILE).read_text(encoding="utf-8"))
        stored = dpapi_protect_bytes(legacy_b64, user_scope=user_scope) if IS_WINDOWS else legacy_b64
        secret_files.write_secret_file(self._next_key_file(), stored)
        self.reset_cache()
        self._ensure_initialized(allow_generate=False)
        assert self._current is not None and self._pending_promotion
        return self._current.kid

    def finish_file_rotation(self) -> None:
        """After every stored value is under the new key: the new key file takes the old one's place, and the
        old one is kept beside it (.master.key.retired.<id>) so a restored backup can still be read."""
        if not self._pending_promotion:
            return
        key_file = Path(settings.MASTER_KEY_FILE)
        next_file = self._next_key_file()
        old_kid = self._old_file_kid or "previous"
        if key_file.exists():
            os.replace(key_file, key_file.with_name(f"{key_file.name}.retired.{old_kid}"))
        os.replace(next_file, key_file)
        self.reset_cache()
        self._ensure_initialized(allow_generate=False)


vault_crypto = CredentialVaultCrypto()


# ----------------------------------------------------------------------------------------------------------
# Start-up check, re-keying and binding of stored values
# ----------------------------------------------------------------------------------------------------------
def _credential_columns():
    return (("encrypted_secret", "secret"), ("encrypted_extra", "extra"))


def rekey_vault_records(db) -> Dict[str, int]:
    """
    Brings every stored secret to the current key and ties it to its record. Values already there are left
    alone, so this is cheap to call at every start. A value that cannot be read (encrypted under a key that
    is not configured, or copied in from another record) is counted and left as it is.
    Does not commit; the caller does.
    """
    from app.models import Credential, LicenseKey
    counts = {"rekeyed": 0, "bound": 0, "unreadable": 0, "licenses": 0}
    current = vault_crypto.current_key_id
    for cred in db.query(Credential).all():
        for attr, column in _credential_columns():
            token = getattr(cred, attr)
            if not token:
                continue
            expected = credential_context(cred.id, column)
            ctx = vault_crypto.token_context(token)
            if ctx == expected and vault_crypto.token_key_id(token) == current:
                continue
            try:
                plain = vault_crypto.decrypt_secret(token, expected)
            except ValueError:
                counts["unreadable"] += 1
                logger.warning("Vault credential '%s' (%s) could not be read with any configured master key, or "
                               "belongs to another record; it was left as it is.", cred.name, column)
                continue
            setattr(cred, attr, vault_crypto.encrypt_secret(plain, expected))
            counts["rekeyed" if vault_crypto.token_key_id(token) not in (None, current) else "bound"] += 1
    # Two-factor secrets and encrypted run output are under the same master key: leaving them on the old key
    # while the old key is retired would lock out every one-time-code account and blank the stored output.
    from app.models import User
    for user in db.query(User).filter(User.totp_secret.isnot(None)).all():
        token, expected = user.totp_secret, f"user:{user.id}:totp"
        if vault_crypto.token_context(token) == expected and vault_crypto.token_key_id(token) == current:
            continue
        try:
            user.totp_secret = vault_crypto.encrypt_secret(vault_crypto.decrypt_secret(token, expected), expected)
            counts["rekeyed"] += 1
        except ValueError:
            counts["unreadable"] += 1
    counts["run_outputs"] = _rekey_run_output(db, current)
    # A licence key is a signed, public value. Keeping it under the vault key only meant that losing that key
    # also read as "no licence" and stopped scheduling.
    for row in db.query(LicenseKey).all():
        if (row.encrypted_key or "").startswith(PLAIN_LICENSE_PREFIX):
            continue
        try:
            row.encrypted_key = PLAIN_LICENSE_PREFIX + (vault_crypto.decrypt_secret(row.encrypted_key) or "")
            counts["licenses"] += 1
        except ValueError:
            counts["unreadable"] += 1
    return counts


def _rekey_run_output(db, current) -> int:
    """Moves encrypted run output (nxenc1: values) to the current key. Raw SQL: the column type would hand back plain text."""
    from sqlalchemy import text
    from app import output_crypto
    done = 0
    for column in ("stdout", "stderr", "runtime_params"):
        rows = db.execute(text(
            f"SELECT id, substr({column}, 1, 80) FROM job_runs WHERE {column} LIKE :p"), {"p": output_crypto.PREFIX + "%"}).fetchall()
        for run_id, head in rows:
            if vault_crypto.token_key_id(head[len(output_crypto.PREFIX):]) == current:
                continue
            value = db.execute(text(f"SELECT {column} FROM job_runs WHERE id = :i"), {"i": run_id}).scalar()
            try:
                plain = vault_crypto.decrypt_secret(value[len(output_crypto.PREFIX):], f"job_run:{column}")
            except ValueError:
                continue
            db.execute(text(f"UPDATE job_runs SET {column} = :v WHERE id = :i"),
                       {"v": output_crypto.PREFIX + vault_crypto.encrypt_secret(plain, f"job_run:{column}"), "i": run_id})
            done += 1
    return done


def assert_vault_key_usable(db, *, allow_generate: bool = True, rekey: bool = True, record: bool = True) -> Dict[str, Any]:
    """
    Call once at start-up, before anything encrypts or decrypts. Raises VaultKeyError (the start must stop)
    when the database holds encrypted secrets and the master key is missing, or is not the key they were
    encrypted with. Otherwise records which key this database belongs to, moves stored values to the current
    key and ties them to their records, and returns a short summary. With rekey=False and record=False it
    only checks and writes nothing.
    """
    from sqlalchemy import or_
    from app.models import Credential, SystemState

    try:
        vault_crypto._ensure_initialized(allow_generate=allow_generate)
    except VaultKeyError:
        raise
    except Exception as exc:
        raise VaultKeyError(f"The credential vault's master key could not be read: {exc}") from exc

    check_row = db.query(SystemState).filter(SystemState.key == KEY_CHECK_STATE_KEY).first()
    current = vault_crypto._current
    assert current is not None
    if check_row and (check_row.value or "").count(":") == 1:
        stored_kid, stored_check = check_row.value.split(":", 1)
        known = vault_crypto._keys.get(stored_kid)
        if known is None or known.check_value != stored_check:
            raise VaultKeyError(
                "The configured master key is not the key this database's credential vault was created with "
                f"(the database expects key id {stored_kid}; configured: {', '.join(sorted(vault_crypto._keys))}). "
                "This usually means the server was rebuilt or the database moved without its key. Set "
                "ENCRYPTION_MASTER_KEY to the escrowed key (see `python -m app.vault_admin export-key` on the "
                "original server), or, during a key change, list the old key in ENCRYPTION_MASTER_KEY_PREVIOUS."
            )
    else:
        # A database from before the key check existed: prove the key against what is stored.
        readable = unreadable = 0
        for cred in db.query(Credential).filter(
            or_(Credential.encrypted_secret.isnot(None), Credential.encrypted_extra.isnot(None))
        ).all():
            for attr, _column in _credential_columns():
                token = getattr(cred, attr)
                if not token or token == _MISMATCH_TOKEN:
                    continue
                try:
                    vault_crypto.decrypt_secret(token)
                    readable += 1
                except ValueError:
                    unreadable += 1
        if unreadable and not readable:
            raise VaultKeyError(
                f"None of the {unreadable} stored secret(s) can be read with the configured master key. This "
                "database belongs to a different key (a rebuilt server, or a database moved without its key). "
                "Restore the original key before starting; nothing was changed."
            )

    summary: Dict[str, Any] = {"key_id": current.kid, "accepted_key_ids": sorted(vault_crypto._keys)}
    if rekey:
        counts = rekey_vault_records(db)
        summary.update(counts)
        if counts["rekeyed"] or vault_crypto._pending_promotion:
            from app.security import log_audit_event
            log_audit_event(
                db, None, "MASTER_KEY_ROTATED", "system", "encryption_master_key",
                f"{counts['rekeyed']} stored secret(s) moved to master key {current.kid}"
                + (f"; {counts['unreadable']} could not be read and were left" if counts["unreadable"] else ""),
                commit=False, actor_name="vault",
            )
    value = f"{current.kid}:{current.check_value}"
    if record or rekey:
        if check_row is None:
            db.add(SystemState(key=KEY_CHECK_STATE_KEY, value=value))
        elif check_row.value != value:
            check_row.value = value
        db.commit()
    if rekey and vault_crypto._pending_promotion and not summary.get("unreadable"):
        vault_crypto.finish_file_rotation()
    return summary


def apply_master_key_protection() -> Optional[str]:
    """
    For the server process only (never an installer or an administrator's shell): when
    MASTER_KEY_DPAPI_SCOPE=user, re-wraps the on-disk master key so that only the account running this process
    can unwrap it. Returns a line for the log, or None when there was nothing to do.
    """
    if not IS_WINDOWS or (settings.ENCRYPTION_MASTER_KEY or "").strip():
        return None
    if settings.MASTER_KEY_DPAPI_SCOPE != "user":
        return None
    key_file = Path(settings.MASTER_KEY_FILE)
    if not key_file.exists():
        return None
    stored = key_file.read_text(encoding="utf-8").strip()
    if secret_files.is_user_scope_token(stored):
        return None
    inner = dpapi_unprotect_bytes(stored) if secret_files.is_dpapi_token(stored) else stored.encode("utf-8")
    secret_files.write_secret_file(key_file, dpapi_protect_bytes(inner, user_scope=True))
    vault_crypto.reset_cache()
    who = secret_files.current_process_identity()
    return (f"The vault master key file is now tied to the service account "
            f"({who[1]}\\{who[2]})" if who else "The vault master key file is now tied to the service account") \
        + "; no other account on this server can unwrap it."


def wrap_env_master_key_with_dpapi() -> str:
    """
    Utility for Windows Server administrators: converts an existing plaintext ENCRYPTION_MASTER_KEY
    inside .env into a machine-bound 'dpapi:...' token in-place (creating no break in decryption).
    """
    if not IS_WINDOWS:
        raise RuntimeError("Windows DPAPI wrapping is only supported on Windows.")
    from app.config import ENV_FILE as env_path
    if not env_path.exists():
        raise FileNotFoundError(f"No .env file found at {env_path}")

    lines = env_path.read_text(encoding="utf-8").splitlines()
    updated = False
    new_lines = []
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("ENCRYPTION_MASTER_KEY="):
            val = stripped.split("=", 1)[1].strip()
            if val and not secret_files.is_dpapi_token(val):
                dpapi_val = dpapi_protect_bytes(val.encode("utf-8"))
                new_lines.append(f"ENCRYPTION_MASTER_KEY={dpapi_val}")
                os.environ["ENCRYPTION_MASTER_KEY"] = dpapi_val
                settings.ENCRYPTION_MASTER_KEY = dpapi_val
                vault_crypto.reset_cache()
                updated = True
                continue
        new_lines.append(line)

    if updated:
        secret_files.write_secret_file(env_path, "\n".join(new_lines) + "\n")
        return "Wrapped ENCRYPTION_MASTER_KEY in .env with Windows DPAPI (machine-bound)."
    return "ENCRYPTION_MASTER_KEY in .env is already DPAPI-protected or unset (using DPAPI .master.key)."


# ----------------------------------------------------------------------------------------------------------
# A stored value only decrypts in the row it was encrypted for
# ----------------------------------------------------------------------------------------------------------
def _install_binding_guard() -> None:
    """
    Most callers decrypt a credential without saying which record they expect (the scheduler, the mail and SMS
    code). This checks it for all of them: when a credential row is loaded and one of its values says it was
    encrypted for a different record, the loaded copy of that value is replaced by a marker that cannot be
    decrypted, so the job fails closed instead of receiving another credential's secret. The row in the
    database is not touched.
    """
    from sqlalchemy import event
    from sqlalchemy.orm.attributes import set_committed_value
    from app.models import Credential

    def _check(target, *_args) -> None:
        if target.id is None:
            return
        for attr, column in _credential_columns():
            token = target.__dict__.get(attr)
            if not token or not token.startswith(ENVELOPE_V3_PREFIX):
                continue
            ctx = vault_crypto.token_context(token)
            if ctx is None or (ctx and ctx != credential_context(target.id, column)):
                logger.error(
                    "Vault credential '%s': the stored %s was encrypted for a different record (%s) and will "
                    "not be decrypted. It was copied into this row from elsewhere.", target.name, column, ctx,
                )
                set_committed_value(target, attr, _MISMATCH_TOKEN)

    event.listen(Credential, "load", _check)
    event.listen(Credential, "refresh", _check)


_install_binding_guard()
