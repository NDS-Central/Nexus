"""
Directory sign-in: Active Directory (Windows logon or LDAPS) and OpenID Connect ID tokens.

What this module is careful about:

Active Directory
  - Only accounts of an allowed domain are tried at all. The server's own local accounts ('.', the machine
    name) are never accepted, and a domain the caller simply typed is not passed to Windows unless it is on
    the list (AD_ALLOWED_DOMAINS; by default the domain this server is joined to).
  - Who the person is, and which groups they are in, is read from the logon itself (the access token Windows
    returns), not looked up afterwards by a bare account name. So the name is always the directory's own
    spelling ("CORP\\jdoe" however it was typed), the identifier is the account's SID, the groups are those of
    the account that actually authenticated, and there is no second lookup that can time out and come back
    empty.
  - Over LDAP the connection must be ldaps:// with the server's certificate checked, and the groups are read
    after the bind. If they cannot be read the sign-in is refused; it is not treated as "no groups".

OpenID Connect
  - The ID token is verified (signature against the provider's published keys, issuer, audience, expiry and
    the one-time value sent with the request), so identity comes from a signed statement and is keyed on
    issuer + subject, which never change, rather than on a display name or e-mail address that can.
"""
from __future__ import annotations

import base64
import ctypes
import hashlib
import json
import logging
import os
import secrets
import socket
import ssl
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from app import secret_files
from app.config import settings
from app.secret_files import IS_WINDOWS

logger = logging.getLogger("scheduler.security")


class DirectoryResult(tuple):
    """
    (ok, canonical_username, display_name, groups, detail), as authenticate_active_directory has always
    returned, plus:
      directory_id   the account's unchanging identifier (its SID), when known
      lookup_failed  the password was right but the account's groups could not be read; the sign-in must be
                     refused without treating the account as having left its groups
    """
    directory_id: Optional[str]
    lookup_failed: bool

    def __new__(cls, ok: bool, canonical: str, display: str, groups: List[str], detail: str,
                directory_id: Optional[str] = None, lookup_failed: bool = False):
        obj = super().__new__(cls, (ok, canonical, display, list(groups), detail))
        obj.directory_id = directory_id
        obj.lookup_failed = lookup_failed
        return obj


# ----------------------------------------------------------------------------------------------------------
# Which domains may sign in
# ----------------------------------------------------------------------------------------------------------
_joined_domains_cache: Optional[Set[str]] = None


def _joined_domain_names() -> Set[str]:
    """The NetBIOS and DNS names of the domain this Windows server is joined to (empty when it is not)."""
    global _joined_domains_cache
    if _joined_domains_cache is not None:
        return _joined_domains_cache
    names: Set[str] = set()
    if IS_WINDOWS:
        from ctypes import wintypes
        try:
            netapi32 = ctypes.WinDLL("netapi32", use_last_error=True)
            name_ptr = wintypes.LPWSTR()
            status = wintypes.DWORD(0)
            netapi32.NetGetJoinInformation.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.LPWSTR),
                                                       ctypes.POINTER(wintypes.DWORD)]
            if netapi32.NetGetJoinInformation(None, ctypes.byref(name_ptr), ctypes.byref(status)) == 0:
                try:
                    if status.value == 3 and name_ptr.value:   # NetSetupDomainName
                        names.add(name_ptr.value.lower())
                finally:
                    netapi32.NetApiBufferFree.argtypes = [ctypes.c_void_p]
                    netapi32.NetApiBufferFree(ctypes.cast(name_ptr, ctypes.c_void_p))
            if names:
                kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
                size = wintypes.DWORD(256)
                buf = ctypes.create_unicode_buffer(size.value)
                if kernel32.GetComputerNameExW(2, buf, ctypes.byref(size)) and buf.value:   # ComputerNameDnsDomain
                    names.add(buf.value.lower())
        except Exception as exc:
            logger.debug("Could not read this server's domain membership: %s", exc)
    _joined_domains_cache = names
    return names


def machine_names() -> Set[str]:
    """Names that mean "an account of this server itself", which directory sign-in never accepts."""
    names = {".", "localhost", "builtin", "nt authority", "nt service", "workgroup", ""}
    for value in (os.environ.get("COMPUTERNAME"), socket.gethostname()):
        if value:
            names.add(value.lower())
            names.add(value.split(".")[0].lower())
    return names


def allowed_ad_domains() -> Set[str]:
    """Lower-case names of the domains whose accounts may sign in."""
    listed = {d.strip().lower() for d in (settings.AD_ALLOWED_DOMAINS or "").replace(";", ",").split(",") if d.strip()}
    if not listed:
        listed = set(_joined_domain_names())
        if settings.AD_DEFAULT_DOMAIN:
            listed.add(settings.AD_DEFAULT_DOMAIN.strip().lower())
    return listed - machine_names()


def split_account(username_input: str, explicit_domain: Optional[str] = None) -> Tuple[str, str]:
    """(domain, account name) from 'DOMAIN\\name', 'name@domain' or a bare name plus the default domain."""
    raw = (username_input or "").strip()
    domain = (explicit_domain or "").strip()
    name = raw
    if "\\" in raw:
        domain, name = raw.split("\\", 1)
    elif "@" in raw and not domain:
        name, domain = raw.split("@", 1)
    elif not domain:
        domain = (settings.AD_DEFAULT_DOMAIN or "").strip()
        if not domain:
            joined = sorted(n for n in _joined_domain_names() if "." not in n) or sorted(_joined_domain_names())
            domain = joined[0] if joined else ""
    return domain.strip(), name.strip()


def account_key(username: str) -> str:
    """
    One key for every spelling of the same account (jdoe, CORP\\jdoe, jdoe@corp.local), used for the sign-in
    lockout so the spellings do not each get their own allowance.
    """
    raw = (username or "").strip().lower()
    if "\\" in raw:
        raw = raw.split("\\", 1)[1]
    elif "@" in raw:
        raw = raw.split("@", 1)[0]
    raw = raw.strip()   # "DOMAIN\\ name" and "name @domain" are the same account split_account looks up
    return raw if len(raw) <= 64 else "sha256:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:40]


# ----------------------------------------------------------------------------------------------------------
# Active Directory
# ----------------------------------------------------------------------------------------------------------
_LOGON32_LOGON_NETWORK = 3
_LOGON32_PROVIDER_DEFAULT = 0


def identity_from_token(handle) -> Tuple[str, str, str, List[str]]:
    """
    (SID, domain, account name, groups) of the account a Windows access token belongs to. Groups are given as
    "DOMAIN\\Group" and include nested membership; groups of the server itself and built-in ones are left
    out, because a mapping must not be satisfiable by a group a server administrator can create locally.
    """
    sid, domain, name = secret_files.token_user(handle)
    local = machine_names()
    allowed = allowed_ad_domains()
    groups: List[str] = []
    for group_sid, group_domain, group_name in secret_files.token_groups(handle):
        if not group_sid.startswith("S-1-5-21-") or group_domain.lower() in local:
            continue
        # A group of a domain that may not sign in here (a trusted forest's, via SID history) counts for nothing.
        if allowed and group_domain.lower() not in allowed:
            continue
        groups.append(f"{group_domain.upper()}\\{group_name}")
    return sid, domain, name, groups


def _windows_logon(domain: str, name: str, password: str) -> DirectoryResult:
    from ctypes import wintypes
    advapi32 = secret_files._advapi32
    advapi32.LogonUserW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
                                    wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi32.LogonUserW.restype = wintypes.BOOL
    typed = f"{domain.upper()}\\{name}"
    handle = wintypes.HANDLE()
    if not advapi32.LogonUserW(name, domain, password, _LOGON32_LOGON_NETWORK, _LOGON32_PROVIDER_DEFAULT,
                               ctypes.byref(handle)):
        return DirectoryResult(False, typed, name, [], f"Windows rejected the sign-in (winerr={ctypes.get_last_error()}).")
    try:
        sid, token_domain, token_name, groups = identity_from_token(handle)
    except Exception as exc:
        return DirectoryResult(False, typed, name, [], f"The account authenticated but its identity and groups "
                               f"could not be read from the logon ({exc}).", lookup_failed=True)
    finally:
        secret_files._kernel32.CloseHandle(handle)
    if not token_domain or token_domain.lower() in machine_names():
        return DirectoryResult(False, typed, name, [], f"'{token_domain}\\{token_name}' is an account of this server, "
                               "not of the directory; local accounts cannot sign in.")
    canonical = f"{token_domain.upper()}\\{token_name}"
    return DirectoryResult(True, canonical, token_name, groups,
                           "Authenticated via Windows Active Directory (LogonUserW).", directory_id=sid)


def _sid_bytes_to_string(raw: bytes) -> Optional[str]:
    try:
        revision, count = raw[0], raw[1]
        authority = int.from_bytes(raw[2:8], "big")
        subs = [str(int.from_bytes(raw[8 + 4 * i:12 + 4 * i], "little")) for i in range(count)]
        return "S-" + "-".join([str(revision), str(authority)] + subs)
    except Exception:
        return None


def _ldap_logon(domain: str, name: str, password: str) -> DirectoryResult:
    typed = f"{domain.upper()}\\{name}" if domain else name
    url = settings.AD_LDAP_URL
    secure = url.lower().startswith("ldaps://")
    if not secure and not settings.AD_LDAP_ALLOW_INSECURE:
        return DirectoryResult(False, typed, name, [], "AD_LDAP_URL must be an ldaps:// address: over ldap:// the "
                               "password would cross the network unencrypted. (AD_LDAP_ALLOW_INSECURE=true permits it.)")
    try:
        import ldap3  # type: ignore
        from ldap3.utils.conv import escape_filter_chars  # type: ignore
    except ImportError:
        return DirectoryResult(False, typed, name, [], "Install the 'ldap3' package to use AD_LDAP_URL.")
    try:
        tls = ldap3.Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=settings.AD_LDAP_CA_BUNDLE or None) if secure else None
        server = ldap3.Server(url, get_info=ldap3.NONE, tls=tls, connect_timeout=8)
        bind_user = f"{domain}\\{name}" if (domain and "." not in domain) else (f"{name}@{domain}" if domain else name)
        conn = ldap3.Connection(server, user=bind_user, password=password, auto_bind=True, receive_timeout=10)
    except Exception as ldap_err:
        return DirectoryResult(False, typed, name, [], f"LDAP bind failed: {ldap_err}")
    try:
        base_dn = settings.AD_LDAP_BASE_DN or (",".join(f"DC={p}" for p in domain.split(".")) if "." in domain else "")
        if not base_dn:
            return DirectoryResult(False, typed, name, [], "The account authenticated, but AD_LDAP_BASE_DN is not set, so "
                                   "its groups cannot be read.", lookup_failed=True)
        wanted_attrs = ["memberOf", "objectSid", "displayName", "sAMAccountName"]
        found = False
        if domain and "." in domain:
            # Bound with name@domain: that is a userPrincipalName, so look up that exact account. The UPN prefix can
            # equal a DIFFERENT user's sAMAccountName, and the first hit of that search is not who just signed in.
            found = conn.search(base_dn, f"(userPrincipalName={escape_filter_chars(name + '@' + domain)})", attributes=wanted_attrs)
        if not found or not conn.entries:
            found = conn.search(base_dn, f"(sAMAccountName={escape_filter_chars(name)})", attributes=wanted_attrs)
        if found and len(conn.entries) > 1:
            return DirectoryResult(False, typed, name, [], f"The account authenticated, but {len(conn.entries)} directory entries "
                                   f"match '{name}' under {base_dn}; the right one cannot be told apart. Narrow AD_LDAP_BASE_DN.",
                                   lookup_failed=True)
        if not found or not conn.entries:
            return DirectoryResult(False, typed, name, [], "The account authenticated, but it was not found under "
                                   f"{base_dn}, so its groups cannot be read.", lookup_failed=True)
        entry = conn.entries[0]
        attrs = entry.entry_attributes_as_dict
        groups = []
        for dn in attrs.get("memberOf") or []:
            first = str(dn).split(",", 1)[0]
            if first.upper().startswith("CN="):
                # A group of a trusted domain is named after ITS domain (the DC= parts of its DN), not the signing-in
                # user's, so a same-named group elsewhere cannot match a mapping written for this domain's group.
                group_domain = ".".join(p.strip()[3:] for p in str(dn).split(",") if p.strip().upper().startswith("DC="))
                own = (domain or "").lower().split(".")[0]
                shown = domain.upper() if (not group_domain or group_domain.lower().split(".")[0] == own) else group_domain.split(".")[0].upper()
                groups.append(f"{shown}\\{first[3:]}")
        sid_raw = (attrs.get("objectSid") or [None])[0]
        sid = sid_raw if isinstance(sid_raw, str) else (_sid_bytes_to_string(sid_raw) if sid_raw else None)
        display = str((attrs.get("displayName") or [name])[0])
        account = str((attrs.get("sAMAccountName") or [name])[0])
        return DirectoryResult(True, f"{domain.upper()}\\{account}", display, groups,
                               "Authenticated via LDAPS.", directory_id=sid)
    except Exception as exc:
        return DirectoryResult(False, typed, name, [], f"The account authenticated, but its groups could not be read "
                               f"({exc}).", lookup_failed=True)
    finally:
        try:
            conn.unbind()
        except Exception:
            pass


class DirectoryRecheck(tuple):
    """(status, groups, detail). status: ok | gone | disabled | unreachable | unsupported."""
    def __new__(cls, status: str, groups: Optional[List[str]] = None, detail: str = ""):
        return super().__new__(cls, (status, list(groups or []), detail))


def recheck_active_directory_account(canonical_username: str, directory_id: Optional[str] = None) -> DirectoryRecheck:
    """
    Asks the directory, with the read-only service account (AD_LDAP_BIND_USER / AD_LDAP_BIND_PASSWORD) and
    without the person's password, whether the account still exists, is enabled and which groups it is in.
    'unsupported' = no LDAP URL or no service account configured (nothing can be checked); 'unreachable' = the
    directory did not answer (the caller decides; it must not treat that as 'account gone').
    """
    if not settings.AD_LDAP_URL or not settings.AD_LDAP_BIND_USER or not settings.AD_LDAP_BIND_PASSWORD:
        # An empty password would be an unauthenticated bind, which some directories accept and answer with nothing.
        return DirectoryRecheck("unsupported", detail="No AD_LDAP_URL / AD_LDAP_BIND_USER / AD_LDAP_BIND_PASSWORD configured.")
    domain, name = split_account(canonical_username)
    url = settings.AD_LDAP_URL
    secure = url.lower().startswith("ldaps://")
    if not secure and not settings.AD_LDAP_ALLOW_INSECURE:
        return DirectoryRecheck("unsupported", detail="AD_LDAP_URL is not ldaps://.")
    try:
        import ldap3  # type: ignore
        from ldap3.utils.conv import escape_filter_chars  # type: ignore
    except ImportError:
        return DirectoryRecheck("unsupported", detail="The 'ldap3' package is not installed.")
    conn = None
    try:
        tls = ldap3.Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=settings.AD_LDAP_CA_BUNDLE or None) if secure else None
        server = ldap3.Server(url, get_info=ldap3.NONE, tls=tls, connect_timeout=8)
        conn = ldap3.Connection(server, user=settings.AD_LDAP_BIND_USER, password=settings.AD_LDAP_BIND_PASSWORD,
                                auto_bind=True, receive_timeout=10)
        base_dn = settings.AD_LDAP_BASE_DN or (",".join(f"DC={p}" for p in domain.split(".")) if "." in domain else "")
        if not base_dn:
            return DirectoryRecheck("unsupported", detail="AD_LDAP_BASE_DN is not set.")
        conn.search(base_dn, f"(sAMAccountName={escape_filter_chars(name)})",
                    attributes=["memberOf", "objectSid", "userAccountControl", "sAMAccountName"])
        if not conn.entries:
            return DirectoryRecheck("gone", detail=f"'{name}' was not found under {base_dn}.")
        attrs = conn.entries[0].entry_attributes_as_dict
        sid_raw = (attrs.get("objectSid") or [None])[0]
        sid = sid_raw if isinstance(sid_raw, str) else (_sid_bytes_to_string(sid_raw) if sid_raw else None)
        if directory_id and sid and sid.lower() != directory_id.lower():
            return DirectoryRecheck("gone", detail="The account name now belongs to a different directory identity.")
        try:
            uac = int((attrs.get("userAccountControl") or [0])[0] or 0)
        except (TypeError, ValueError):
            uac = 0
        if uac & 0x2:   # ACCOUNTDISABLE
            return DirectoryRecheck("disabled", detail="The directory account is disabled.")
        groups = []
        for dn in attrs.get("memberOf") or []:
            first = str(dn).split(",", 1)[0]
            if first.upper().startswith("CN="):
                # A group of a trusted domain is named after ITS domain (the DC= parts of its DN), not the signing-in
                # user's, so a same-named group elsewhere cannot match a mapping written for this domain's group.
                group_domain = ".".join(p.strip()[3:] for p in str(dn).split(",") if p.strip().upper().startswith("DC="))
                own = (domain or "").lower().split(".")[0]
                shown = domain.upper() if (not group_domain or group_domain.lower().split(".")[0] == own) else group_domain.split(".")[0].upper()
                groups.append(f"{shown}\\{first[3:]}")
        return DirectoryRecheck("ok", groups, "The directory account is present and enabled.")
    except Exception as exc:
        return DirectoryRecheck("unreachable", detail=f"The directory could not be asked ({exc}).")
    finally:
        try:
            if conn is not None:
                conn.unbind()
        except Exception:
            pass


def authenticate_active_directory(username_input: str, password: str,
                                  explicit_domain: Optional[str] = None) -> DirectoryResult:
    """
    Authenticates an Active Directory account by Windows logon (on a domain-joined Windows server) or by an
    LDAPS bind (AD_LDAP_URL). Returns a DirectoryResult; its detail text is for the audit trail, not for the
    person signing in.
    """
    domain, name = split_account(username_input, explicit_domain)
    typed = f"{domain.upper()}\\{name}" if domain else name
    if not password:
        return DirectoryResult(False, typed, name, [], "Password cannot be empty.")
    if not name:
        return DirectoryResult(False, typed, name, [], "No account name was given.")
    if not domain or domain.lower() in machine_names():
        return DirectoryResult(False, typed, name, [], "A directory (domain) account is required; accounts of this "
                               "server itself cannot sign in. Set AD_DEFAULT_DOMAIN to let people omit the domain.")
    allowed = allowed_ad_domains()
    if domain.lower() not in allowed:
        return DirectoryResult(False, typed, name, [], f"Domain '{domain}' is not one whose accounts may sign in "
                               f"(AD_ALLOWED_DOMAINS: {', '.join(sorted(allowed)) or 'none configured'}). "
                               "The password was not tested.")
    if settings.AD_LDAP_URL:
        return _ldap_logon(domain, name, password)
    if IS_WINDOWS:
        return _windows_logon(domain, name, password)
    return DirectoryResult(False, typed, name, [], "Active Directory sign-in needs a Windows host or AD_LDAP_URL.")


# ----------------------------------------------------------------------------------------------------------
# OpenID Connect
# ----------------------------------------------------------------------------------------------------------
def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def new_pkce_pair() -> Tuple[str, str]:
    """(code_verifier, code_challenge) for the S256 method."""
    verifier = _b64url(secrets.token_bytes(48))
    return verifier, _b64url(hashlib.sha256(verifier.encode("ascii")).digest())


_HASHES = {"256": "SHA256", "384": "SHA384", "512": "SHA512"}


def verify_id_token(id_token: str, jwks: Dict[str, Any], issuer: str, client_id: str, nonce: str,
                    now: Optional[float] = None) -> Dict[str, Any]:
    """
    Checks an OpenID Connect ID token and returns its claims. Raises ValueError (with the reason) unless the
    signature verifies against one of the provider's keys and the token was issued by `issuer`, for
    `client_id`, has not expired, and carries the one-time value this sign-in attempt sent.
    """
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    try:
        header_b64, payload_b64, sig_b64 = id_token.split(".")
        header = json.loads(_b64url_decode(header_b64))
        claims = json.loads(_b64url_decode(payload_b64))
        signature = _b64url_decode(sig_b64)
    except Exception as exc:
        raise ValueError("the ID token is not a well-formed signed token") from exc
    alg = str(header.get("alg") or "")
    if alg[:2] not in ("RS", "PS", "ES") or alg[2:] not in _HASHES:
        raise ValueError(f"the ID token's signing method '{alg}' is not accepted")
    digest = getattr(hashes, _HASHES[alg[2:]])()

    keys = [k for k in (jwks.get("keys") or []) if k.get("use", "sig") == "sig"]
    kid = header.get("kid")
    candidates = [k for k in keys if k.get("kid") == kid] if kid else keys
    if not candidates:
        raise ValueError("the provider publishes no key matching the ID token")
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    verified = False
    for jwk in candidates:
        try:
            if alg[:2] in ("RS", "PS") and jwk.get("kty") == "RSA":
                public = rsa.RSAPublicNumbers(
                    int.from_bytes(_b64url_decode(jwk["e"]), "big"), int.from_bytes(_b64url_decode(jwk["n"]), "big")
                ).public_key()
                pad = padding.PKCS1v15() if alg[:2] == "RS" else padding.PSS(
                    mgf=padding.MGF1(digest), salt_length=digest.digest_size)
                if public.key_size < 2048:
                    continue   # a provider key that small can be factored
                public.verify(signature, signing_input, pad, digest)
                verified = True
            elif alg[:2] == "ES" and jwk.get("kty") == "EC":
                curve = {"P-256": ec.SECP256R1(), "P-384": ec.SECP384R1(), "P-521": ec.SECP521R1()}[jwk["crv"]]
                # The curve must be the one the algorithm names, and the signature must be exactly r || s for it.
                expected_crv, size = {"256": ("P-256", 32), "384": ("P-384", 48), "512": ("P-521", 66)}[alg[2:]]
                if jwk["crv"] != expected_crv or len(signature) != 2 * size:
                    continue
                public = ec.EllipticCurvePublicNumbers(
                    int.from_bytes(_b64url_decode(jwk["x"]), "big"), int.from_bytes(_b64url_decode(jwk["y"]), "big"), curve
                ).public_key()
                half = len(signature) // 2
                der = encode_dss_signature(int.from_bytes(signature[:half], "big"), int.from_bytes(signature[half:], "big"))
                public.verify(der, signing_input, ec.ECDSA(digest))
                verified = True
        except (InvalidSignature, KeyError, ValueError):
            continue
        if verified:
            break
    if not verified:
        raise ValueError("the ID token's signature does not verify against the provider's keys")

    current = time.time() if now is None else now
    if str(claims.get("iss") or "").rstrip("/") != (issuer or "").rstrip("/"):
        raise ValueError(f"the ID token was issued by '{claims.get('iss')}', not by the configured provider")
    aud = claims.get("aud")
    audiences = aud if isinstance(aud, list) else [aud]
    if client_id not in audiences or (claims.get("azp") and claims.get("azp") != client_id):
        raise ValueError("the ID token was issued for a different application")
    try:
        if float(claims.get("exp", 0)) < current - 60:
            raise ValueError("the ID token has expired")
        if claims.get("iat") is not None and float(claims["iat"]) > current + 300:
            raise ValueError("the ID token is dated in the future")
    except (TypeError, ValueError) as exc:
        if "ID token" in str(exc):
            raise
        raise ValueError("the ID token's dates are not readable") from exc
    if not nonce or not secrets.compare_digest(str(claims.get("nonce") or ""), nonce):
        raise ValueError("the ID token does not belong to this sign-in attempt (nonce mismatch)")
    if not claims.get("sub"):
        raise ValueError("the ID token names no subject")
    return claims
