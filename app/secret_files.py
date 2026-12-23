"""
Key files on disk: written atomically, readable only by the account that owns them, and (on Windows) wrapped
with DPAPI.

This module imports nothing else from the application, so app.config can use it for the session-signing key
while app.security uses it for the vault master key.

Why it exists:
  - A key file used to be written in place (a crash mid-write left a truncated key) and with whatever
    permissions the folder handed out. On Windows os.chmod does not restrict access at all, so until an
    administrator ran the folder lock-down script any local user could read the keys.
  - Machine-scope DPAPI can be unwrapped by every account on the server. User scope ties the blob to the
    service account; it is offered as a setting (MASTER_KEY_DPAPI_SCOPE=user) because it also means only that
    account can ever read the file again.
"""
from __future__ import annotations

import base64
import ctypes
import logging
import os
import platform
import secrets
import subprocess
import tempfile
from pathlib import Path
from typing import List, Optional, Tuple, Union

logger = logging.getLogger("scheduler.secret_files")

IS_WINDOWS = platform.system().lower() == "windows"
DPAPI_PREFIX = "dpapi:"            # machine scope: any account on this server can unwrap it
DPAPI_USER_PREFIX = "dpapiu:"      # user scope: only the account that wrapped it can
_DPAPI_ENTROPY = b"NexusOrchestrator-MasterKey-Entropy-v2"   # legacy tokens only; new ones carry random entropy
_DPAPI_V3 = "v3."   # token body "v3.<entropy>.<blob>": a random 32-byte entropy per wrapping, stored with the key


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64u_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    decoded = base64.urlsafe_b64decode((text + pad).encode("ascii"))
    # Enforce canonical RFC 4648 §3.5 base64url encoding (rejects mutated trailing padding bits)
    if b64u_encode(decoded) != text.rstrip("="):
        raise ValueError("Non-canonical base64url token")
    return decoded


if IS_WINDOWS:
    from ctypes import wintypes

    class _DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]

    class _SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

    _crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    _crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB), wintypes.LPCWSTR, ctypes.POINTER(_DATA_BLOB), ctypes.c_void_p,
        ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptProtectData.restype = wintypes.BOOL
    _crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB), ctypes.c_void_p, ctypes.POINTER(_DATA_BLOB), ctypes.c_void_p,
        ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptUnprotectData.restype = wintypes.BOOL

    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL
    _kernel32.GetCurrentProcess.restype = wintypes.HANDLE

    _advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    _advapi32.OpenProcessToken.restype = wintypes.BOOL
    _advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
    ]
    _advapi32.GetTokenInformation.restype = wintypes.BOOL
    _advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    _advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    _advapi32.LookupAccountSidW.argtypes = [
        wintypes.LPCWSTR, ctypes.c_void_p, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD),
        wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(ctypes.c_int),
    ]
    _advapi32.LookupAccountSidW.restype = wintypes.BOOL

    _CRYPTPROTECT_UI_FORBIDDEN = 0x01
    _CRYPTPROTECT_LOCAL_MACHINE = 0x04
    _TOKEN_QUERY = 0x0008
    _TOKEN_USER = 1
    _TOKEN_GROUPS = 2
    _SE_GROUP_ENABLED = 0x00000004
    _SE_GROUP_USE_FOR_DENY_ONLY = 0x00000010


# ----------------------------------------------------------------------------------------------------------
# DPAPI
# ----------------------------------------------------------------------------------------------------------
def dpapi_protect(raw_bytes: bytes, user_scope: bool = False) -> str:
    """Wraps bytes with Windows DPAPI. Machine scope gives 'dpapi:<base64>', user scope 'dpapiu:<base64>'."""
    if not IS_WINDOWS:
        raise RuntimeError("Windows DPAPI is only available on Windows hosts.")

    entropy = secrets.token_bytes(32)  # per-install random value, kept inside the token (no shared constant)
    in_buf = ctypes.create_string_buffer(raw_bytes, len(raw_bytes))
    in_blob = _DATA_BLOB(len(raw_bytes), in_buf)
    ent_buf = ctypes.create_string_buffer(entropy, len(entropy))
    ent_blob = _DATA_BLOB(len(entropy), ent_buf)
    out_blob = _DATA_BLOB()
    flags = _CRYPTPROTECT_UI_FORBIDDEN | (0 if user_scope else _CRYPTPROTECT_LOCAL_MACHINE)
    ok = _crypt32.CryptProtectData(
        ctypes.byref(in_blob), "NexusOrchestrator Vault Master Key", ctypes.byref(ent_blob), None, None, flags,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise RuntimeError(f"Windows DPAPI CryptProtectData failed (error={ctypes.get_last_error()})")
    try:
        protected = ctypes.string_at(out_blob.pbData, out_blob.cbData)
        return (f"{DPAPI_USER_PREFIX if user_scope else DPAPI_PREFIX}"
                f"{_DPAPI_V3}{b64u_encode(entropy)}.{b64u_encode(protected)}")
    finally:
        if out_blob.pbData:
            _kernel32.LocalFree(ctypes.cast(out_blob.pbData, ctypes.c_void_p))


def is_dpapi_token(text: str) -> bool:
    low = (text or "").strip().lower()
    return low.startswith(DPAPI_PREFIX) or low.startswith(DPAPI_USER_PREFIX)


def is_legacy_entropy_token(text: str) -> bool:
    """True for a DPAPI token wrapped with the old hard-coded entropy (it should be re-wrapped)."""
    low = (text or "").strip().lower()
    for prefix in (DPAPI_USER_PREFIX, DPAPI_PREFIX):
        if low.startswith(prefix):
            return not low[len(prefix):].lstrip().startswith(_DPAPI_V3)
    return False


def is_user_scope_token(text: str) -> bool:
    return (text or "").strip().lower().startswith(DPAPI_USER_PREFIX)


def dpapi_unprotect(token: str) -> bytes:
    """Unwraps a 'dpapi:' or 'dpapiu:' token."""
    if not IS_WINDOWS:
        raise RuntimeError("Cannot unwrap a 'dpapi:' master key on a non-Windows OS.")
    cleaned = token.strip()
    user_scope = is_user_scope_token(cleaned)
    encoded = cleaned[len(DPAPI_USER_PREFIX if user_scope else DPAPI_PREFIX):].strip()
    entropy = _DPAPI_ENTROPY
    if encoded.startswith(_DPAPI_V3):
        _, ent_text, blob_text = encoded.split(".", 2)
        entropy = b64u_decode(ent_text)
        encoded = blob_text
    enc_bytes = b64u_decode(encoded)

    in_buf = ctypes.create_string_buffer(enc_bytes, len(enc_bytes))
    in_blob = _DATA_BLOB(len(enc_bytes), in_buf)
    ent_buf = ctypes.create_string_buffer(entropy, len(entropy))
    ent_blob = _DATA_BLOB(len(entropy), ent_buf)
    out_blob = _DATA_BLOB()
    ok = _crypt32.CryptUnprotectData(
        ctypes.byref(in_blob), None, ctypes.byref(ent_blob), None, None, _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        err = ctypes.get_last_error()
        who = (
            "This key is tied to the Windows account that protected it (the service account); it cannot be read "
            "as any other account." if user_scope else
            "DPAPI keys can only be unwrapped on the Windows Server that protected them."
        )
        raise RuntimeError(f"Windows DPAPI CryptUnprotectData failed (error={err}). {who}")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            _kernel32.LocalFree(ctypes.cast(out_blob.pbData, ctypes.c_void_p))


# ----------------------------------------------------------------------------------------------------------
# Windows access tokens (who is this process; who did LogonUser just sign in)
# ----------------------------------------------------------------------------------------------------------
def _sid_to_string(sid_ptr) -> str:
    out = wintypes.LPWSTR()
    if not _advapi32.ConvertSidToStringSidW(sid_ptr, ctypes.byref(out)):
        raise OSError(f"ConvertSidToStringSid failed (error={ctypes.get_last_error()})")
    try:
        return out.value or ""
    finally:
        _kernel32.LocalFree(ctypes.cast(out, ctypes.c_void_p))


def _lookup_sid(sid_ptr) -> Optional[Tuple[str, str]]:
    """(domain, name) for a SID, or None when Windows cannot name it."""
    name_len, dom_len, use = wintypes.DWORD(0), wintypes.DWORD(0), ctypes.c_int(0)
    _advapi32.LookupAccountSidW(None, sid_ptr, None, ctypes.byref(name_len), None, ctypes.byref(dom_len), ctypes.byref(use))
    if not name_len.value:
        return None
    name_buf = ctypes.create_unicode_buffer(name_len.value)
    dom_buf = ctypes.create_unicode_buffer(max(1, dom_len.value))
    if not _advapi32.LookupAccountSidW(None, sid_ptr, name_buf, ctypes.byref(name_len), dom_buf,
                                       ctypes.byref(dom_len), ctypes.byref(use)):
        return None
    return dom_buf.value, name_buf.value


def _token_info(handle, info_class: int):
    needed = wintypes.DWORD(0)
    _advapi32.GetTokenInformation(handle, info_class, None, 0, ctypes.byref(needed))
    if not needed.value:
        raise OSError(f"GetTokenInformation failed (error={ctypes.get_last_error()})")
    buf = ctypes.create_string_buffer(needed.value)
    if not _advapi32.GetTokenInformation(handle, info_class, buf, needed.value, ctypes.byref(needed)):
        raise OSError(f"GetTokenInformation failed (error={ctypes.get_last_error()})")
    return buf


def token_user(handle) -> Tuple[str, str, str]:
    """(SID, domain, account name) of the account an access token belongs to."""
    buf = _token_info(handle, _TOKEN_USER)
    entry = ctypes.cast(buf, ctypes.POINTER(_SID_AND_ATTRIBUTES)).contents
    sid = _sid_to_string(entry.Sid)
    named = _lookup_sid(entry.Sid) or ("", "")
    return sid, named[0], named[1]


def token_groups(handle) -> List[Tuple[str, str, str]]:
    """(SID, domain, name) of every group the token really grants (enabled, not deny-only), nested ones included."""
    buf = _token_info(handle, _TOKEN_GROUPS)
    count = ctypes.cast(buf, ctypes.POINTER(wintypes.DWORD)).contents.value
    offset = ctypes.sizeof(ctypes.c_void_p)  # the array is pointer-aligned after the count
    array = ctypes.cast(ctypes.byref(buf, offset), ctypes.POINTER(_SID_AND_ATTRIBUTES * count)).contents
    groups: List[Tuple[str, str, str]] = []
    for entry in array:
        if not (entry.Attributes & _SE_GROUP_ENABLED) or (entry.Attributes & _SE_GROUP_USE_FOR_DENY_ONLY):
            continue
        named = _lookup_sid(entry.Sid)
        if not named:
            continue
        groups.append((_sid_to_string(entry.Sid), named[0], named[1]))
    return groups


def current_process_identity() -> Optional[Tuple[str, str, str]]:
    """(SID, domain, name) of the account this process runs as; None off Windows or when it cannot be read."""
    if not IS_WINDOWS:
        return None
    handle = wintypes.HANDLE()
    if not _advapi32.OpenProcessToken(_kernel32.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(handle)):
        return None
    try:
        return token_user(handle)
    except OSError:
        return None
    finally:
        _kernel32.CloseHandle(handle)


# ----------------------------------------------------------------------------------------------------------
# Files
# ----------------------------------------------------------------------------------------------------------
def restrict_to_owner(path: Union[str, Path]) -> bool:
    """
    Leaves the file readable only by the account running this process (and, on Windows, SYSTEM and the
    Administrators group, who can take any file anyway). Returns False when that could not be done; the caller
    carries on, because a key that exists with loose permissions is still better than no key.
    """
    path = str(path)
    if not IS_WINDOWS:
        try:
            os.chmod(path, 0o600)
            return True
        except OSError as exc:
            logger.warning("Could not restrict %s to its owner: %s", path, exc)
            return False
    who = current_process_identity()
    grants = ["*S-1-5-18:(F)", "*S-1-5-32-544:(F)"]
    if who and who[0] not in ("S-1-5-18",):
        grants.insert(0, f"*{who[0]}:(F)")
    try:
        done = subprocess.run(
            ["icacls", path, "/inheritance:r", "/grant:r", *grants],
            capture_output=True, text=True, timeout=20, check=False,
        )
        if done.returncode != 0:
            logger.warning("Could not restrict %s to the service account: %s", path, (done.stdout or done.stderr or "").strip()[:300])
            return False
        return True
    except Exception as exc:
        logger.warning("Could not restrict %s to the service account: %s", path, exc)
        return False


def write_secret_file(path: Union[str, Path], data: Union[str, bytes]) -> None:
    """
    Writes a key file so that it is never half-written and never readable by others, even for a moment: the
    content goes to a new file created owner-only in the same folder, is flushed to disk, restricted, and only
    then moved over the old file in one step.
    """
    path = Path(path)
    payload = data.encode("utf-8") if isinstance(data, str) else data
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        # Restricted while still empty: on Windows mkstemp gives the file the folder's permissions, so writing first
        # left the secret readable by whoever the folder allows until the restriction was applied.
        restrict_to_owner(tmp_name)
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def read_protected_text(path: Union[str, Path]) -> Optional[str]:
    """The secret kept in a key file: unwrapped if it is DPAPI-protected, as stored otherwise. None if absent."""
    path = Path(path)
    if not path.exists():
        return None
    stored = path.read_text(encoding="utf-8").strip()
    if not stored:
        return None
    if is_dpapi_token(stored):
        plain = dpapi_unprotect(stored).decode("utf-8").strip()
        if is_legacy_entropy_token(stored):
            # Migration: same scope, fresh random entropy. Failure to re-wrap never blocks reading the key.
            try:
                write_secret_file(path, dpapi_protect(plain.encode("utf-8"), user_scope=is_user_scope_token(stored)))
                logger.info("Re-wrapped %s with per-install DPAPI entropy.", path)
            except Exception as err:  # noqa: BLE001
                logger.warning("Could not re-wrap %s with per-install DPAPI entropy: %s", path, err)
        return plain
    return stored


def write_protected_text(path: Union[str, Path], value: str, user_scope: bool = False) -> None:
    """Stores a secret in a key file: DPAPI-wrapped on Windows, owner-only everywhere, written atomically."""
    stored = dpapi_protect(value.encode("utf-8"), user_scope=user_scope) if IS_WINDOWS else value
    write_secret_file(path, stored)
