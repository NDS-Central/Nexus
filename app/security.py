import base64
import ctypes
from dataclasses import dataclass
import hashlib
import hmac
import json
import logging
import os
import platform
import secrets
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from typing import List, Optional, Set, Tuple

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.config import settings, normalize_origin
from app.database import get_db

logger = logging.getLogger("scheduler.security")

IS_WINDOWS = platform.system().lower() == "windows"
ENVELOPE_PREFIX = "v2:aes256gcm:"
DPAPI_PREFIX = "dpapi:"
PBKDF2_ITERATIONS = 600_000

_KEK_WRAP_AAD = b"nexus:v2:aes256gcm:kek-wrap"
_PAYLOAD_AAD = b"nexus:v2:aes256gcm:payload"
_DPAPI_ENTROPY = b"NexusOrchestrator-MasterKey-Entropy-v2"


# ==============================================================================
# 1. WINDOWS DPAPI MASTER KEY PROTECTION (Crypt32.dll Machine-Bound Wrapping)
# ==============================================================================
def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64u_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    decoded = base64.urlsafe_b64decode((text + pad).encode("ascii"))
    # Enforce canonical RFC 4648 §3.5 base64url encoding (rejects mutated trailing padding bits)
    if _b64u_encode(decoded) != text.rstrip("="):
        raise ValueError("Non-canonical base64url token")
    return decoded


if IS_WINDOWS:
    from ctypes import wintypes

    class _DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]

    _crypt32 = ctypes.windll.crypt32
    _kernel32 = ctypes.windll.kernel32

    _crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        wintypes.LPCWSTR,
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptProtectData.restype = wintypes.BOOL

    _crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptUnprotectData.restype = wintypes.BOOL

    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL

    _advapi32 = ctypes.windll.advapi32
    _advapi32.LogonUserW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    _advapi32.LogonUserW.restype = wintypes.BOOL

    _CRYPTPROTECT_UI_FORBIDDEN = 0x01
    _CRYPTPROTECT_LOCAL_MACHINE = 0x04
    _LOGON32_LOGON_NETWORK = 3
    _LOGON32_PROVIDER_DEFAULT = 0


def dpapi_protect_bytes(raw_bytes: bytes) -> str:
    """Wraps raw master-key bytes with Windows Machine-Scope DPAPI ('dpapi:<base64>')."""
    if not IS_WINDOWS:
        raise RuntimeError("Windows DPAPI is only available on Windows hosts.")

    in_buf = ctypes.create_string_buffer(raw_bytes, len(raw_bytes))
    in_blob = _DATA_BLOB(len(raw_bytes), in_buf)

    ent_buf = ctypes.create_string_buffer(_DPAPI_ENTROPY, len(_DPAPI_ENTROPY))
    ent_blob = _DATA_BLOB(len(_DPAPI_ENTROPY), ent_buf)

    out_blob = _DATA_BLOB()
    flags = _CRYPTPROTECT_UI_FORBIDDEN | _CRYPTPROTECT_LOCAL_MACHINE
    ok = _crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "NexusOrchestrator Vault Master Key",
        ctypes.byref(ent_blob),
        None,
        None,
        flags,
        ctypes.byref(out_blob),
    )
    if not ok:
        err = ctypes.get_last_error()
        raise RuntimeError(f"Windows DPAPI CryptProtectData failed (error={err})")

    try:
        protected = ctypes.string_at(out_blob.pbData, out_blob.cbData)
        return f"{DPAPI_PREFIX}{_b64u_encode(protected)}"
    finally:
        if out_blob.pbData:
            _kernel32.LocalFree(ctypes.cast(out_blob.pbData, ctypes.c_void_p))


def dpapi_unprotect_bytes(token: str) -> bytes:
    """Unwraps a 'dpapi:<base64>' master-key token using Windows DPAPI."""
    if not IS_WINDOWS:
        raise RuntimeError("Cannot unwrap a 'dpapi:' master key on a non-Windows OS.")

    encoded = token[len(DPAPI_PREFIX):].strip()
    enc_bytes = _b64u_decode(encoded)

    in_buf = ctypes.create_string_buffer(enc_bytes, len(enc_bytes))
    in_blob = _DATA_BLOB(len(enc_bytes), in_buf)

    ent_buf = ctypes.create_string_buffer(_DPAPI_ENTROPY, len(_DPAPI_ENTROPY))
    ent_blob = _DATA_BLOB(len(_DPAPI_ENTROPY), ent_buf)

    out_blob = _DATA_BLOB()
    ok = _crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        ctypes.byref(ent_blob),
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        err = ctypes.get_last_error()
        raise RuntimeError(
            f"Windows DPAPI CryptUnprotectData failed (error={err}). "
            "DPAPI keys can only be unwrapped on the Windows Server that protected them."
        )

    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            _kernel32.LocalFree(ctypes.cast(out_blob.pbData, ctypes.c_void_p))


# ==============================================================================
# 2. CREDENTIAL VAULT CRYPTOGRAPHY (AES-256-GCM ENVELOPE + LEGACY FERNET V1)
# ==============================================================================
class CredentialVaultCrypto:
    """
    Enterprise Authenticated Envelope Encryption for secrets stored at rest:
      - Cipher        : AES-256-GCM (NIST SP 800-38D / CNSA 2.0 256-bit AEAD)
      - Architecture  : Per-secret random 256-bit Data Encryption Key (DEK) + 96-bit nonce,
                        wrapped by a 256-bit Key Encryption Key (KEK) derived via HKDF-SHA512.
      - Key Protection: Windows DPAPI (Crypt32 Machine-Bound) for on-disk master keys on Windows,
                        plus full support for DPAPI-wrapped or raw ENCRYPTION_MASTER_KEY in .env.
      - Compatibility : Transparently decrypts legacy v1 Fernet tokens ('gAAAAA...') for zero-downtime upgrades.
    """

    def __init__(self):
        self._kek_aesgcm: Optional[AESGCM] = None
        self._legacy_fernet: Optional[Fernet] = None
        self._key_protection_mode: str = "Uninitialized"

    def reset_cache(self) -> None:
        self._kek_aesgcm = None
        self._legacy_fernet = None
        self._key_protection_mode = "Uninitialized"

    @property
    def key_protection_mode(self) -> str:
        self._ensure_initialized()
        return self._key_protection_mode

    def _parse_master_material(self, raw_str: str, source_label: str) -> Tuple[bytes, bytes, str]:
        """
        Returns (master_32_bytes, fernet_b64_key_44_bytes, protection_mode_description).
        Preserves exact compatibility with existing 44-char Fernet base64 keys while feeding
        full 256-bit entropy into HKDF-SHA512 for AES-256-GCM envelope encryption.
        """
        cleaned = raw_str.strip()
        is_dpapi = False
        if cleaned.lower().startswith(DPAPI_PREFIX):
            unwrapped = dpapi_unprotect_bytes(cleaned)
            is_dpapi = True
            # Check if unwrapped bytes were a 44-byte Fernet base64 string or raw 32-byte key
            if len(unwrapped) == 32:
                return unwrapped, base64.urlsafe_b64encode(unwrapped), f"Windows DPAPI ({source_label})"
            cleaned = unwrapped.decode("utf-8").strip()

        # Check if cleaned is a valid 32-byte urlsafe-base64 key (standard 44-char Fernet key)
        try:
            fernet_test = Fernet(cleaned.encode("utf-8"))
            _ = fernet_test
            raw_32 = base64.urlsafe_b64decode(cleaned.encode("utf-8"))
            mode = f"Windows DPAPI ({source_label})" if is_dpapi else f"{source_label} (256-bit Master Key)"
            return raw_32, cleaned.encode("utf-8"), mode
        except Exception:
            # Arbitrary passphrase -> derive 256-bit key via 600k-iteration PBKDF2-HMAC-SHA512 (keep legacy 200k Fernet for v1 compat)
            legacy_kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=32,
                salt=b"nexus-orchestrator-vault-kdf-salt",
                iterations=200_000,
            )
            legacy_b64 = base64.urlsafe_b64encode(legacy_kdf.derive(cleaned.encode("utf-8")))

            v2_kdf = PBKDF2HMAC(
                algorithm=hashes.SHA512(),
                length=32,
                salt=b"nexus-orchestrator-vault-kdf-v2-sha512",
                iterations=PBKDF2_ITERATIONS,
            )
            master_32 = v2_kdf.derive(cleaned.encode("utf-8"))
            mode = f"Windows DPAPI ({source_label})" if is_dpapi else f"{source_label} (PBKDF2-SHA512 Derived)"
            return master_32, legacy_b64, mode

    def _ensure_initialized(self) -> None:
        if self._kek_aesgcm is not None and self._legacy_fernet is not None:
            return

        raw_env_key = (settings.ENCRYPTION_MASTER_KEY or "").strip()
        if raw_env_key:
            master_32, legacy_b64, mode = self._parse_master_material(raw_env_key, "ENV Master Key")
        else:
            key_file = settings.MASTER_KEY_FILE
            if key_file.exists():
                stored_text = key_file.read_text(encoding="utf-8").strip()
                master_32, legacy_b64, mode = self._parse_master_material(stored_text, ".master.key")
                # Auto-upgrade plaintext .master.key on Windows to DPAPI machine-bound protection!
                if IS_WINDOWS and not stored_text.lower().startswith(DPAPI_PREFIX):
                    try:
                        dpapi_token = dpapi_protect_bytes(stored_text.encode("utf-8"))
                        key_file.write_text(dpapi_token, encoding="utf-8")
                        mode = "Windows DPAPI (.master.key)"
                        logger.info("Upgraded on-disk .master.key to Windows DPAPI machine-bound encryption.")
                    except Exception as dp_err:
                        logger.warning(f"Could not apply Windows DPAPI wrapper to .master.key: {dp_err}")
            else:
                raw_32 = secrets.token_bytes(32)
                legacy_b64 = base64.urlsafe_b64encode(raw_32)
                master_32 = raw_32
                if IS_WINDOWS:
                    dpapi_token = dpapi_protect_bytes(legacy_b64)
                    key_file.write_text(dpapi_token, encoding="utf-8")
                    mode = "Windows DPAPI (.master.key)"
                else:
                    key_file.write_bytes(legacy_b64)
                    try:
                        os.chmod(key_file, 0o600)
                    except Exception:
                        pass
                    mode = "Local Keyring (.master.key 0600)"
                logger.info(f"Generated new 256-bit Credential Vault Master Key ({mode}) at {key_file}")

        # Derive dedicated 256-bit Key Encryption Key (KEK) using NIST SP 800-56C HKDF-SHA512
        hkdf = HKDF(
            algorithm=hashes.SHA512(),
            length=32,
            salt=b"nexus-orchestrator-hkdf-sha512-salt-v2",
            info=b"nexus-orchestrator-vault-kek-aes256gcm-v2",
        )
        kek_bytes = hkdf.derive(master_32)
        self._kek_aesgcm = AESGCM(kek_bytes)
        self._legacy_fernet = Fernet(legacy_b64)
        self._key_protection_mode = mode

    def is_current_format(self, ciphertext: Optional[str]) -> bool:
        return bool(ciphertext and ciphertext.startswith(ENVELOPE_PREFIX))

    def encrypt_secret(self, plaintext: Optional[str]) -> Optional[str]:
        """
        Encrypts a secret using AES-256-GCM Envelope Encryption:
          1. Generates a unique random 256-bit Data Encryption Key (DEK) & 96-bit data nonce.
          2. Encrypts plaintext with AES-256-GCM(DEK).
          3. Wraps DEK with AES-256-GCM(KEK) using a fresh 96-bit wrap nonce.
        """
        if plaintext is None or plaintext == "":
            return None
        self._ensure_initialized()
        assert self._kek_aesgcm is not None

        dek = secrets.token_bytes(32)
        data_nonce = secrets.token_bytes(12)
        wrap_nonce = secrets.token_bytes(12)

        data_cipher = AESGCM(dek).encrypt(data_nonce, plaintext.encode("utf-8"), _PAYLOAD_AAD)
        wrapped_dek = self._kek_aesgcm.encrypt(wrap_nonce, dek, _KEK_WRAP_AAD)

        return (
            f"{ENVELOPE_PREFIX}"
            f"{_b64u_encode(wrap_nonce)}."
            f"{_b64u_encode(wrapped_dek)}."
            f"{_b64u_encode(data_nonce)}."
            f"{_b64u_encode(data_cipher)}"
        )

    def decrypt_secret(self, ciphertext: Optional[str]) -> Optional[str]:
        """Decrypts v2 AES-256-GCM envelope tokens (and legacy v1 Fernet tokens transparently)."""
        if not ciphertext:
            return None
        self._ensure_initialized()
        assert self._kek_aesgcm is not None and self._legacy_fernet is not None

        if ciphertext.startswith(ENVELOPE_PREFIX):
            body = ciphertext[len(ENVELOPE_PREFIX):]
            parts = body.split(".")
            if len(parts) != 4:
                raise ValueError("Malformed AES-256-GCM envelope token.")
            try:
                wrap_nonce = _b64u_decode(parts[0])
                wrapped_dek = _b64u_decode(parts[1])
                data_nonce = _b64u_decode(parts[2])
                data_cipher = _b64u_decode(parts[3])

                dek = self._kek_aesgcm.decrypt(wrap_nonce, wrapped_dek, _KEK_WRAP_AAD)
                plain_bytes = AESGCM(dek).decrypt(data_nonce, data_cipher, _PAYLOAD_AAD)
                return plain_bytes.decode("utf-8")
            except Exception as exc:
                logger.debug("AES-256-GCM authentication or decryption failed (tampered ciphertext or wrong master key).")
                raise ValueError("Unable to authenticate/decrypt secret with current encryption master key.") from exc

        # Fallback: Legacy v1 Fernet token ('gAAAAA...')
        try:
            plain = self._legacy_fernet.decrypt(ciphertext.encode("utf-8"))
            return plain.decode("utf-8")
        except InvalidToken as exc:
            logger.debug("Failed to decrypt legacy Fernet secret: Invalid master key or corrupted token.")
            raise ValueError("Unable to decrypt secret with current encryption master key.") from exc

    def encrypt_json(self, data: Optional[dict]) -> Optional[str]:
        if not data:
            return None
        return self.encrypt_secret(json.dumps(data))

    def decrypt_json(self, ciphertext: Optional[str]) -> dict:
        if not ciphertext:
            return {}
        raw = self.decrypt_secret(ciphertext)
        if not raw:
            return {}
        try:
            parsed = json.loads(raw)
            return parsed if isinstance(parsed, dict) else {}
        except Exception:
            return {}


vault_crypto = CredentialVaultCrypto()


# ==============================================================================
# 3. PASSWORD HASHING (600,000 PBKDF2-HMAC-SHA256) & HMAC-SHA512 TOKENS
# ==============================================================================
def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt}${dk.hex()}"


def password_needs_rehash(stored_hash: str) -> bool:
    try:
        algo, iterations_str, _, _ = stored_hash.split("$", 3)
        return algo != "pbkdf2_sha256" or int(iterations_str) < PBKDF2_ITERATIONS
    except Exception:
        return True


def verify_password(password: str, stored_hash: str) -> bool:
    if not stored_hash or "$" not in stored_hash:
        return False
    try:
        algo, iterations_str, salt, hex_digest = stored_hash.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt.encode("utf-8"),
            int(iterations_str),
        )
        return secrets.compare_digest(dk.hex(), hex_digest)
    except Exception:
        return False


def generate_api_key() -> tuple[str, str, str]:
    """Returns (raw_api_key, prefix_for_display, sha256_hash_for_db)."""
    raw_key = f"nxk_{secrets.token_urlsafe(32)}"
    prefix = raw_key[:12]
    key_hash = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
    return raw_key, prefix, key_hash


def hash_api_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.strip().encode("utf-8")).hexdigest()


def validate_new_password(password: Optional[str], username: str = "") -> None:
    """The one password rule for local accounts, used when an account is created and whenever its password is
    set, reset or changed. Raises ValueError with a message that can be shown to the person."""
    from app.config import INSECURE_ADMIN_PASSWORDS
    pw = password or ""
    if len(pw) < settings.PASSWORD_MIN_LENGTH:
        raise ValueError(f"The password must be at least {settings.PASSWORD_MIN_LENGTH} characters long.")
    if len(pw) > 256:
        raise ValueError("The password must be at most 256 characters long.")
    if pw.strip().lower() in INSECURE_ADMIN_PASSWORDS or (username and pw.strip().lower() == username.strip().lower()):
        raise ValueError("Choose a password that is not a well-known default or the same as the username.")


def _sign_payload(payload: dict) -> str:
    payload_b64 = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).decode("utf-8").rstrip("=")
    sig = hmac.new(
        settings.AUTH_SECRET_KEY.encode("utf-8"),
        payload_b64.encode("utf-8"),
        hashlib.sha512,
    ).hexdigest()
    return f"{payload_b64}.{sig}"


def create_access_token(user_id: int, username: str, role: str, expires_hours: Optional[int] = None,
                        token_version: int = 0) -> str:
    now = int(time.time())
    payload = {
        "sub": user_id,
        "username": username,
        "role": role,
        "alg": "HS512",
        "ver": int(token_version or 0),
        "iat": now,
        "exp": now + ((expires_hours or settings.SESSION_LIFETIME_HOURS) * 3600),
    }
    payload_b64 = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).decode("utf-8").rstrip("=")
    sig = hmac.new(
        settings.AUTH_SECRET_KEY.encode("utf-8"),
        payload_b64.encode("utf-8"),
        hashlib.sha512,
    ).hexdigest()
    return f"{payload_b64}.{sig}"


def verify_access_token(token: str) -> Optional[dict]:
    if not token or "." not in token:
        return None
    try:
        payload_b64, sig = token.split(".", 1)
        # Support HMAC-SHA512 (128 hex chars) and legacy HMAC-SHA256 (64 hex chars) during rollout
        digest_mod = hashlib.sha512 if len(sig) == 128 else hashlib.sha256
        expected_sig = hmac.new(
            settings.AUTH_SECRET_KEY.encode("utf-8"),
            payload_b64.encode("utf-8"),
            digest_mod,
        ).hexdigest()
        if not secrets.compare_digest(sig, expected_sig):
            return None
        padding = "=" * (-len(payload_b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(payload_b64 + padding).decode("utf-8"))
        if payload.get("exp", 0) < int(time.time()):
            return None
        return payload
    except Exception:
        return None


# --- Live-output (WebSocket) tickets -------------------------------------------------------------------------
# A browser cannot send an Authorization header when it opens a WebSocket, and putting the session token in the
# address would leave it in proxy and server logs. The page instead asks for a ticket: signed, good for one
# connection and for half a minute, and useless for anything but opening a live-output stream.
WS_TICKET_SECONDS = 30
_used_ws_tickets: dict = {}
_ws_ticket_lock = threading.Lock()


def create_ws_ticket(user_id: int, username: str, token_version: int) -> str:
    return _sign_payload({
        "sub": user_id,
        "username": username,
        "ver": int(token_version or 0),
        "aud": "ws",
        "jti": secrets.token_urlsafe(12),
        "exp": int(time.time()) + WS_TICKET_SECONDS,
    })


def redeem_ws_ticket(ticket: str) -> Optional[dict]:
    """The ticket's contents if it is genuine, unexpired and has not been used before; otherwise None."""
    payload = verify_access_token(ticket)
    if not payload or payload.get("aud") != "ws" or not payload.get("jti"):
        return None
    now = time.time()
    with _ws_ticket_lock:
        for jti in [j for j, exp in _used_ws_tickets.items() if exp < now]:
            _used_ws_tickets.pop(jti, None)
        if payload["jti"] in _used_ws_tickets:
            return None
        _used_ws_tickets[payload["jti"]] = payload.get("exp", now) + 5
    return payload


# ==============================================================================
# 4. ROLE-BASED ACCESS CONTROL (RBAC) MATRIX & DEPENDENCIES
# ==============================================================================
ROLE_PERMISSIONS: dict[str, Set[str]] = {
    "admin": {
        "view",
        "operate",
        "manage_jobs",
        "manage_customers",
        "manage_queues",
        "manage_holidays",
        "manage_variables",
        "use_credentials",
        "manage_credentials",
        "reveal_credentials",
        "rotate_passwords",
        "manage_users",
        "view_audit",
        "purge_run_history",
        "approve_jobs",
    },
    "operator": {
        "view",
        "operate",
        "manage_jobs",
        "manage_customers",
        "manage_queues",
        "manage_holidays",
        "manage_variables",
        "use_credentials",
    },
    # The three roles below split what "operator" combines, so that writing a job, approving it and running it
    # can be given to different people.
    # Runs, pauses and stops existing jobs; cannot change them.
    "job_runner": {
        "view",
        "operate",
    },
    # Writes and changes jobs and their supporting records; cannot run them.
    "job_author": {
        "view",
        "manage_jobs",
        "manage_customers",
        "manage_queues",
        "manage_holidays",
        "manage_variables",
        "use_credentials",
    },
    # Reviews and approves (or rejects) other people's job changes; cannot write or run jobs.
    "job_approver": {
        "view",
        "approve_jobs",
    },
    "credential_rotator": {
        "rotate_passwords",
    },
    "viewer": {
        "view",
    },
    # Read-only reviewer: can see everything a viewer can, plus the audit log, and can change nothing.
    # Lets someone other than the administrators being audited read and export the trail.
    "auditor": {
        "view",
        "view_audit",
    },
}


@dataclass
class Principal:
    id: Optional[int]
    username: str
    role: str
    auth_method: str  # "bearer", "api_key", "dev_default"
    auth_provider: str = "local"
    allowed_customer_ids: Optional[Set[int]] = None  # None = Unrestricted access to all Client Folders

    def has_permission(self, perm: str) -> bool:
        allowed = ROLE_PERMISSIONS.get(self.role, set())
        return perm in allowed

    @property
    def is_customer_scoped(self) -> bool:
        return self.allowed_customer_ids is not None

    def can_access_customer(self, customer_id: Optional[int]) -> bool:
        if self.allowed_customer_ids is None:
            return True
        return customer_id is not None and customer_id in self.allowed_customer_ids


def parse_scope(raw_json: Optional[str]) -> Optional[Set[int]]:
    """
    Reads a stored Client Folder restriction. Nothing stored (or an empty list) means "all folders"; a list of
    folder ids means only those. Anything else - text that is not a list, or a list holding something that is
    not a folder id - raises ValueError, so a damaged value is never read as "all folders".
    """
    if raw_json is None or not str(raw_json).strip():
        return None
    parsed = json.loads(raw_json)
    if not isinstance(parsed, list):
        raise ValueError("a Client Folder restriction must be a list of folder ids")
    ids: Set[int] = set()
    for item in parsed:
        if isinstance(item, bool) or not str(item).strip().isdigit():
            raise ValueError(f"'{item}' is not a Client Folder id")
        ids.add(int(str(item).strip()))
    return ids or None


def _parse_scope_set(raw_json: Optional[str]) -> Optional[Set[int]]:
    """As parse_scope, but a damaged value gives access to no folder at all rather than failing the request."""
    try:
        return parse_scope(raw_json)
    except Exception as exc:
        logger.warning("Unreadable Client Folder restriction %r treated as 'no folders': %s", raw_json, exc)
        return set()


def authenticate_active_directory(
    username_input: str,
    password: str,
    explicit_domain: Optional[str] = None,
) -> Tuple[bool, str, str, List[str], str]:
    """
    Authenticates an Active Directory account using:
      1. Native Windows Win32 LogonUserW (advapi32.dll) + ADSI group lookup on domain-joined Windows Servers, OR
      2. Standard LDAP bind if AD_LDAP_URL is configured (with optional ldap3).
    Returns (authenticated_ok, canonical_username, display_name, ad_groups, detail_message).
    """
    if not password:
        return False, username_input, username_input, [], "Password cannot be empty."

    raw = username_input.strip()
    domain = (explicit_domain or "").strip()
    sam_user = raw

    if "\\" in raw:
        domain, sam_user = raw.split("\\", 1)
    elif "@" in raw and not domain:
        sam_user, domain = raw.split("@", 1)
    elif not domain and settings.AD_DEFAULT_DOMAIN:
        domain = settings.AD_DEFAULT_DOMAIN

    canonical = f"{domain.upper()}\\{sam_user}" if domain else sam_user

    # Path A: Native Windows LogonUserW (zero external dependencies on Windows Server!)
    if IS_WINDOWS and not settings.AD_LDAP_URL:
        token_handle = wintypes.HANDLE()
        dom_arg = domain if domain else "."
        ok = _advapi32.LogonUserW(
            sam_user,
            dom_arg,
            password,
            _LOGON32_LOGON_NETWORK,
            _LOGON32_PROVIDER_DEFAULT,
            ctypes.byref(token_handle),
        )
        if not ok:
            err = ctypes.get_last_error()
            return False, canonical, sam_user, [], f"Active Directory LogonUserW rejected credentials (winerr={err})."
        if token_handle:
            _kernel32.CloseHandle(token_handle)

        groups: List[str] = []
        display_name = canonical
        try:
            env = os.environ.copy()
            env["_NX_AD_SAM"] = sam_user
            ps_cmd = (
                "$ErrorActionPreference='Stop'; "
                "$s = New-Object System.DirectoryServices.DirectorySearcher(\"(sAMAccountName=$($env:_NX_AD_SAM))\"); "
                "[void]$s.PropertiesToLoad.Add('displayName'); [void]$s.PropertiesToLoad.Add('memberOf'); "
                "$r = $s.FindOne(); if ($r) { "
                "$dn = ($r.Properties['displayname'] | Select-Object -First 1); "
                "$grps = @($r.Properties['memberof'] | ForEach-Object { if ($_ -match 'CN=([^,]+)') { $Matches[1] } }); "
                "@{ display_name = [string]$dn; groups = $grps } | ConvertTo-Json -Compress }"
            )
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                env=env,
                capture_output=True,
                text=True,
                timeout=4,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                ad_info = json.loads(proc.stdout.strip())
                if ad_info.get("display_name"):
                    display_name = str(ad_info["display_name"])
                raw_groups = ad_info.get("groups") or []
                if isinstance(raw_groups, str):
                    raw_groups = [raw_groups]
                for g in raw_groups:
                    groups.append(str(g))
                    if domain:
                        groups.append(f"{domain.upper()}\\{g}")
        except Exception as grp_err:
            logger.debug(f"AD group lookup skipped/warning for {canonical}: {grp_err}")

        return True, canonical, display_name, groups, "Authenticated via Windows Active Directory (LogonUserW)."

    # Path B: LDAP / LDAPS bind (cross-platform or explicit AD_LDAP_URL)
    if settings.AD_LDAP_URL:
        try:
            import ldap3  # type: ignore
            server = ldap3.Server(settings.AD_LDAP_URL, get_info=ldap3.NONE)
            bind_user = f"{domain}\\{sam_user}" if (domain and "." not in domain) else (f"{sam_user}@{domain}" if domain else sam_user)
            conn = ldap3.Connection(server, user=bind_user, password=password, auto_bind=True)
            conn.unbind()
            return True, canonical, canonical, [], f"Authenticated via LDAP ({settings.AD_LDAP_URL})."
        except ImportError:
            return False, canonical, sam_user, [], "Install 'ldap3' package to use AD_LDAP_URL on non-Windows hosts."
        except Exception as ldap_err:
            return False, canonical, sam_user, [], f"LDAP bind failed: {ldap_err}"

    return False, canonical, sam_user, [], "Active Directory authentication requires a Windows host or AD_LDAP_URL configured."


def resolve_directory_role_and_scope(
    db: Session,
    provider: str,
    canonical_username: str,
    groups: List[str],
    upn_or_email: Optional[str] = None,
) -> Optional[Tuple[str, Optional[List[int]]]]:
    """
    Matches authenticated AD/OIDC user & groups against DirectoryRoleMapping rules.
    Returns (highest_role, merged_allowed_customer_ids_or_None_for_all), or None if no mapping matched.
    """
    from app.models import DirectoryRoleMapping

    role_rank = {"viewer": 1, "auditor": 2, "credential_rotator": 3, "job_runner": 4, "job_approver": 5,
                 "job_author": 6, "operator": 7, "admin": 8}
    mappings = db.query(DirectoryRoleMapping).filter(
        DirectoryRoleMapping.provider == provider,
        DirectoryRoleMapping.is_active == True,
    ).all()

    user_candidates = {canonical_username.lower()}
    if "\\" in canonical_username:
        user_candidates.add(canonical_username.split("\\", 1)[1].lower())
    if upn_or_email:
        user_candidates.add(upn_or_email.lower())
        if "@" in upn_or_email:
            user_candidates.add(upn_or_email.split("@", 1)[0].lower())

    group_candidates = {g.lower() for g in (groups or [])}
    for g in list(group_candidates):
        if "\\" in g:
            group_candidates.add(g.split("\\", 1)[1])

    matched_rules: List[DirectoryRoleMapping] = []
    for m in mappings:
        val_low = m.match_value.strip().lower()
        if m.match_type == "user" and val_low in user_candidates:
            matched_rules.append(m)
        elif m.match_type == "group" and val_low in group_candidates:
            matched_rules.append(m)

    if not matched_rules:
        if provider == "active_directory" and settings.AD_AUTO_PROVISION_DEFAULT_ROLE in role_rank:
            return settings.AD_AUTO_PROVISION_DEFAULT_ROLE, None
        return None

    # A rule whose folder restriction cannot be read is ignored rather than read as "all folders".
    usable: List[Tuple[DirectoryRoleMapping, Optional[Set[int]]]] = []
    for r in matched_rules:
        try:
            usable.append((r, parse_scope(r.allowed_customer_ids)))
        except Exception as exc:
            logger.warning("Directory role mapping %s ('%s') ignored: unreadable Client Folder restriction (%s)",
                           r.id, r.match_value, exc)
    if not usable:
        return None

    # The role and the folders it applies to come from the same rules: only the rules that grant the highest
    # matching role decide the folders. A lower role's wider reach (for example "viewer on every folder") must
    # not turn "admin on one folder" into "admin on every folder".
    best_rank = max(role_rank.get(r.role, 0) for r, _ in usable)
    top = [(r, scope) for r, scope in usable if role_rank.get(r.role, 0) == best_rank]
    best_role = top[0][0].role
    if any(scope is None for _, scope in top):
        return best_role, None
    merged_ids: Set[int] = set()
    for _, scope in top:
        merged_ids.update(scope or set())
    return best_role, sorted(merged_ids)


def is_auth_enforced(db: Session) -> bool:
    if settings.AUTH_REQUIRED:
        return True
    from app.models import SystemState
    row = db.query(SystemState).filter(SystemState.key == "strict_auth_mode").first()
    return bool(row and row.value == "true")


def _origin_is_allow_listed(origin: str) -> bool:
    """Case-insensitive, default-port-insensitive match against CORS_ALLOWED_ORIGINS (entries may omit the scheme)."""
    allowed = settings.CORS_ALLOWED_ORIGINS
    if "*" in allowed:
        return True
    if not origin:
        return False
    norm = normalize_origin(origin)
    host_port = norm.split("://", 1)[-1]
    return any(norm == a or host_port == a for a in allowed)


def _origin_is_trusted(headers) -> bool:
    """
    True for non-browser clients (no Origin / Sec-Fetch-Site), allow-listed origins, and genuine same-origin
    browser requests.

    Modern browsers send `Sec-Fetch-Site`, which page scripts cannot forge and which stays correct even when a
    reverse proxy (IIS ARR, load balancer) rewrites the Host header, so it is trusted first. For older browsers
    we fall back to comparing Origin with Host / X-Forwarded-Host.
    """
    from urllib.parse import urlparse
    origin = (headers.get("Origin") or "").strip()
    if _origin_is_allow_listed(origin):
        return True
    fetch_site = (headers.get("Sec-Fetch-Site") or "").strip().lower()
    if fetch_site:
        return fetch_site in ("same-origin", "none")
    if not origin:
        return True
    if origin.lower() == "null":
        return False
    netloc = urlparse(origin).netloc.lower()
    hosts = {(headers.get("Host") or "").lower()}
    fwd = headers.get("X-Forwarded-Host") or ""
    if fwd:
        hosts.add(fwd.split(",")[0].strip().lower())
    return bool(netloc) and netloc in hosts


def _cross_origin_block_message(headers) -> str:
    origin = (headers.get("Origin") or "").strip() or "(none)"
    fetch_site = (headers.get("Sec-Fetch-Site") or "").strip() or "(not sent)"
    logger.warning(
        "Blocked cross-site request in unauthenticated mode: Origin=%s Host=%s Sec-Fetch-Site=%s allowed=%s",
        origin, headers.get("Host"), fetch_site, settings.CORS_ALLOWED_ORIGINS,
    )
    return (
        f"Cross-origin request blocked (browser Origin '{origin}', Sec-Fetch-Site '{fetch_site}'). "
        f"Sign in first, or set AUTH_REQUIRED=true, or add exactly '{normalize_origin(origin) if origin != '(none)' else origin}' "
        f"to CORS_ALLOWED_ORIGINS in .env and restart."
    )


def _as_utc(value: Optional[datetime]) -> Optional[datetime]:
    """SQLite hands timestamps back without a time zone; they are stored in UTC."""
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


# What an account that must first choose a new password may still call.
_PASSWORD_CHANGE_PATHS = ("/api/auth/me", "/api/auth/change-password", "/api/auth/logout")


def _principal_from_session(db: Session, payload: dict, request=None) -> Principal:
    """Turns a verified session token (or live-output ticket) into the account it belongs to, as it is now."""
    from app.models import User
    user = db.query(User).filter(User.id == payload.get("sub"), User.is_active == True).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User account disabled or not found.")
    # The numeric id alone is not enough: a database can hand a deleted account's id to a new one.
    if payload.get("username") != user.username:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired session token.")
    if int(payload.get("ver") or 0) != int(user.token_version or 0):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="This session has ended (signed out, or the account's password or access changed). Sign in again.",
        )
    if user.must_change_password:
        path = getattr(getattr(request, "url", None), "path", "")
        if path not in _PASSWORD_CHANGE_PATHS:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Password change required: choose a new password before doing anything else.",
            )
    return Principal(
        id=user.id,
        username=user.username,
        role=user.role,
        auth_method="bearer",
        auth_provider=user.auth_provider or "local",
        allowed_customer_ids=_parse_scope_set(user.allowed_customer_ids),
    )


def get_current_principal(request: Request, db: Session = Depends(get_db)) -> Principal:
    from app.models import User, ApiKey, utcnow

    # 1. Check X-API-Key header (for automation / external password rotators / CI)
    api_key_header = request.headers.get("X-API-Key")
    if api_key_header:
        hashed = hash_api_key(api_key_header)
        key_rec = db.query(ApiKey).filter(ApiKey.key_hash == hashed, ApiKey.is_active == True).first()
        if not key_rec:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or revoked API key.")
        if key_rec.expires_at and _as_utc(key_rec.expires_at) < utcnow():
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="API key has expired.")
        if key_rec.role not in ROLE_PERMISSIONS:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="API key has an unknown role.")
        key_rec.last_used_at = utcnow()
        db.commit()
        return Principal(
            id=key_rec.id,
            username=f"apikey:{key_rec.name}",
            role=key_rec.role,
            auth_method="api_key",
            auth_provider="api_key",
            allowed_customer_ids=_parse_scope_set(key_rec.allowed_customer_ids),
        )

    # 2. Check Authorization: Bearer <token>
    auth_header = request.headers.get("Authorization")
    if auth_header and auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
        payload = verify_access_token(token)
        # A live-output ticket is not a session: it opens one stream and nothing else.
        if not payload or payload.get("aud"):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired session token.")
        return _principal_from_session(db, payload, request)

    # 3. Check if strict authentication is enforced
    force_header = request.headers.get("X-Require-Auth", "").lower() in ("true", "1", "yes")
    if is_auth_enforced(db) or force_header:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Sign in via /api/auth/login or supply an X-API-Key header.",
        )

    # 4. Development convenience fallback when AUTH_REQUIRED=false and no token supplied.
    #    This grants admin to anyone who can reach the port, so at minimum refuse state-changing
    #    requests (and WebSocket handshakes) that a *browser on another site* is making (CSRF).
    if getattr(request, "method", "WEBSOCKET") not in ("GET", "HEAD", "OPTIONS") and not _origin_is_trusted(request.headers):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=_cross_origin_block_message(request.headers),
        )
    return Principal(id=1, username="admin (unauthenticated-dev)", role="admin", auth_method="dev_default")


class _CaseInsensitiveHeaders(dict):
    def __init__(self, items=()):
        super().__init__((k.lower(), v) for k, v in items)

    def get(self, key, default=None):
        return super().get(key.lower(), default)

    def __setitem__(self, key, value):
        super().__setitem__(key.lower(), value)


class _ConnectionCredentials:
    """Minimal Request stand-in (exposes only `.headers`) so WebSocket handshakes reuse get_current_principal."""

    def __init__(self, headers: dict):
        self.headers = headers


def authenticate_websocket(websocket, db: Session) -> Principal:
    """
    Authenticates a WebSocket handshake. Browsers cannot set headers on WebSocket, so besides the usual
    Authorization / X-API-Key headers this accepts `?ticket=<one-time ticket>` from POST /api/auth/ws-ticket.
    Session tokens and API keys are not accepted in the address, where proxies and servers log them.
    Honors strict-auth mode exactly like REST (dev fallback only when auth is not enforced).
    Raises HTTPException (401) on failure.
    """
    headers = _CaseInsensitiveHeaders(websocket.headers.items())
    qp = websocket.query_params
    if qp.get("token") or qp.get("api_key"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session tokens and API keys are not accepted in the address. Use a ticket from "
                   "POST /api/auth/ws-ticket, or send the Authorization / X-API-Key header.",
        )
    if qp.get("ticket"):
        payload = redeem_ws_ticket(qp.get("ticket"))
        if not payload:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid, expired or already used ticket.")
        return _principal_from_session(db, payload, None)
    return get_current_principal(_ConnectionCredentials(headers), db)  # type: ignore[arg-type]


class LoginThrottle:
    """
    In-memory brute-force protection. After LOGIN_MAX_FAILURES failed sign-ins for the same
    (client IP, username) within LOGIN_LOCKOUT_SECONDS, further attempts from that pair are rejected
    (even with the correct password) until the window expires. A per-IP cap (4x) also slows username spraying.
    Keying on IP+username (not username alone) prevents an attacker from locking real users out.
    Note: behind a reverse proxy, all clients share the proxy's IP unless it is the direct peer.
    """

    def __init__(self):
        self._failures: dict = {}
        self._reported: dict = {}
        import threading
        self._lock = threading.Lock()

    def first_report(self, ip: Optional[str], username: str) -> bool:
        """True once per lockout for each (client, username): refused attempts during a lockout are written to
        the audit trail once, not once per attempt, so they cannot be used to flood it."""
        now = time.time()
        key = (ip, username.lower()[:256])
        with self._lock:
            for k in [k for k, t in self._reported.items() if now - t > settings.LOGIN_LOCKOUT_SECONDS]:
                self._reported.pop(k, None)
            if key in self._reported:
                return False
            self._reported[key] = now
            return True

    def _prune(self, now: float) -> None:
        window = settings.LOGIN_LOCKOUT_SECONDS
        for k in [k for k, v in self._failures.items() if not v or now - v[-1] > window]:
            self._failures.pop(k, None)

    def _recent(self, key, now: float) -> list:
        window = settings.LOGIN_LOCKOUT_SECONDS
        return [t for t in self._failures.get(key, []) if now - t <= window]

    def retry_after(self, ip: Optional[str], username: str) -> int:
        """Seconds the caller must wait (0 = allowed)."""
        now = time.time()
        with self._lock:
            self._prune(now)
            for key, limit in (((ip, username.lower()), settings.LOGIN_MAX_FAILURES),
                               ((ip, None), settings.LOGIN_MAX_FAILURES * 4)):
                recent = self._recent(key, now)
                if len(recent) >= limit:
                    return max(1, int(settings.LOGIN_LOCKOUT_SECONDS - (now - recent[-1])))
        return 0

    def record_failure(self, ip: Optional[str], username: str) -> None:
        now = time.time()
        with self._lock:
            for key in ((ip, username.lower()), (ip, None)):
                self._failures.setdefault(key, []).append(now)

    def reset(self, ip: Optional[str], username: str) -> None:
        with self._lock:
            self._failures.pop((ip, username.lower()), None)
            self._reported.pop((ip, username.lower()[:256]), None)


login_throttle = LoginThrottle()


def require_permission(permission: str):
    def _dependency(principal: Principal = Depends(get_current_principal)) -> Principal:
        if not principal.has_permission(permission):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied: role '{principal.role}' lacks required permission '{permission}'.",
            )
        return principal
    return _dependency


def require_global_permission(permission: str):
    """Like require_permission, but also refuses principals restricted to specific Client Folders.
    Used for items shared by every client (queues, holiday calendars, global variables): a client-scoped user
    may use them in their jobs but not change them."""
    base = require_permission(permission)

    def _dependency(principal: Principal = Depends(base)) -> Principal:
        if principal.is_customer_scoped:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied: this item is shared by all clients. Users limited to specific Client Folders can use it but not change it.",
            )
        return principal
    return _dependency


def log_audit_event(
    db: Session,
    principal: Optional[Principal],
    action: str,
    target_type: str,
    target_name: Optional[str] = None,
    details: Optional[str] = None,
    ip_address: Optional[str] = None,
    *,
    commit: bool = True,
    before: Optional[dict] = None,
    after: Optional[dict] = None,
) -> None:
    """
    Records an audit event.

    commit=False adds the row to the caller's transaction instead of committing on its own: call it before the
    caller's own db.commit(), so the change and its audit record are saved together or not at all.
    before/after are the old and new values of what changed; the differences are stored with the event (large
    or possibly secret fields as a hash only).
    The client address comes from the current request when ip_address is not given.
    """
    from app import audit
    from app.models import AuditLog

    if before is not None or after is not None:
        changes = audit.describe_changes(before, after)
        if changes:
            details = ((details + " | ") if details else "") + "changes=" + json.dumps(changes, ensure_ascii=False, default=str)
    entry = AuditLog(
        timestamp=datetime.now(timezone.utc),
        actor=principal.username if principal else "system",
        actor_role=principal.role if principal else "system",
        actor_id=principal.id if principal else None,
        auth_method=principal.auth_method if principal else None,
        action=action,
        target_type=target_type,
        target_name=target_name,
        details=details,
        ip_address=ip_address or audit.request_client_ip.get(),
    )
    db.add(entry)
    audit.mark_audit_pending(db)
    if commit:
        db.commit()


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
            if val and not val.lower().startswith(DPAPI_PREFIX):
                dpapi_val = dpapi_protect_bytes(val.encode("utf-8"))
                new_lines.append(f"ENCRYPTION_MASTER_KEY={dpapi_val}")
                os.environ["ENCRYPTION_MASTER_KEY"] = dpapi_val
                settings.ENCRYPTION_MASTER_KEY = dpapi_val
                vault_crypto.reset_cache()
                updated = True
                continue
        new_lines.append(line)

    if updated:
        env_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
        return "Wrapped ENCRYPTION_MASTER_KEY in .env with Windows DPAPI (machine-bound)."
    return "ENCRYPTION_MASTER_KEY in .env is already DPAPI-protected or unset (using DPAPI .master.key)."


if __name__ == "__main__":
    if "--wrap-env-key" in sys.argv:
        print(wrap_env_master_key_with_dpapi())
