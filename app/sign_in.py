"""
Sign-in building blocks: password hashing and the password rule, server-side sessions, the failed sign-in
lockout, and one-time codes (TOTP).

Sessions. A session token names a row in user_sessions. Without a live row the token is refused, so:
  - signing out ends that one session, not every device of the account;
  - a session left idle longer than SESSION_IDLE_TIMEOUT_MINUTES ends (the console's own background refresh,
    sent with the header X-Nexus-Background: 1, does not count as use);
  - a token made by someone who obtained the signing key, but with no session row, does not work.

Lockout. Failed sign-ins are counted in the database (login_throttle), so the count survives a restart and is
shared by every process. Three counters apply: one address trying one account, one address trying any account,
and one account being tried from any address. Every spelling of an account name shares one counter.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import random
import secrets
import struct
import time
from datetime import datetime, timedelta, timezone
from typing import List, Optional, Tuple, overload
from urllib.parse import quote

from fastapi import HTTPException, status

from app.config import settings
from app.directory_auth import account_key

logger = logging.getLogger("scheduler.security")

PBKDF2_ITERATIONS = 600_000


def _now() -> datetime:
    return datetime.now(timezone.utc)


@overload
def _aware(value: datetime) -> datetime: ...
@overload
def _aware(value: None) -> None: ...
@overload
def _aware(value: Optional[datetime]) -> Optional[datetime]: ...
def _aware(value: Optional[datetime]) -> Optional[datetime]:
    """SQLite hands timestamps back without a time zone; they are stored in UTC."""
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


# ----------------------------------------------------------------------------------------------------------
# Passwords
# ----------------------------------------------------------------------------------------------------------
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
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), int(iterations_str))
        return secrets.compare_digest(dk.hex(), hex_digest)
    except Exception:
        return False


# A sign-in for a name that has no account still does the same amount of work as one that has, so how long
# the answer takes does not say which names exist.
_dummy_hash: Optional[str] = None


def burn_password_check(password: str) -> None:
    global _dummy_hash
    if _dummy_hash is None:
        _dummy_hash = hash_password(secrets.token_urlsafe(16))
    verify_password(password or "", _dummy_hash)


# Passwords published with earlier releases; an account still using one is made to change it at sign-in.
KNOWN_DEFAULT_PASSWORDS = {"admin123!", "operator123!", "viewer123!"}
# The passwords people reach for first. Short on purpose: length does most of the work, this stops the rest.
_COMMON_PASSWORDS = {
    "password", "passw0rd", "p@ssw0rd", "p@ssword", "letmein", "welcome", "welcome1", "welcome123", "changeme",
    "qwerty", "qwertyuiop", "administrator", "iloveyou", "monkey", "dragon", "football", "baseball", "sunshine",
    "princess", "master", "trustno1", "abc123", "abcd1234", "admin", "root", "nexus", "nexusorchestrator",
    "scheduler", "jobscheduler", "summer", "winter", "spring", "autumn", "secret", "default", "test", "temp",
}


def _is_weak_pattern(pw: str, username: str) -> Optional[str]:
    low = pw.strip().lower()
    if low in KNOWN_DEFAULT_PASSWORDS:
        return "Choose a password that is not a well-known default or the same as the username."
    if username and low == username.strip().lower():
        return "Choose a password that is not a well-known default or the same as the username."
    core = low.rstrip("0123456789!@#$%^&*().,-_ ")
    year_stripped = core
    if core in _COMMON_PASSWORDS or year_stripped.replace(" ", "") in _COMMON_PASSWORDS:
        return "That password is too easy to guess (a common word with digits or symbols added). Choose another."
    if username and len(username.strip()) >= 3 and core == username.strip().lower():
        return "The password must not be the username with digits or symbols added."
    if len(set(low)) <= 3:
        return "That password repeats the same few characters. Choose another."
    for run in ("0123456789", "abcdefghijklmnopqrstuvwxyz", "qwertyuiopasdfghjklzxcvbnm"):
        if len(low) >= 8 and (low in run * 3 or low in (run[::-1]) * 3):
            return "That password is a simple sequence. Choose another."
    return None


def validate_new_password(password: Optional[str], username: str = "", user=None) -> None:
    """
    The one password rule for local accounts, used when an account is created and whenever its password is
    set, reset or changed. Raises ValueError with a message that can be shown to the person. With `user`, the
    password may also not be the account's current password or one of its last PASSWORD_HISTORY_COUNT.
    """
    from app.config import INSECURE_ADMIN_PASSWORDS
    pw = password or ""
    if len(pw) < settings.PASSWORD_MIN_LENGTH:
        raise ValueError(f"The password must be at least {settings.PASSWORD_MIN_LENGTH} characters long.")
    if len(pw) > 256:
        raise ValueError("The password must be at most 256 characters long.")
    if pw.strip().lower() in INSECURE_ADMIN_PASSWORDS:
        raise ValueError("Choose a password that is not a well-known default or the same as the username.")
    weak = _is_weak_pattern(pw, username)
    if weak:
        raise ValueError(weak)
    if user is not None and settings.PASSWORD_HISTORY_COUNT:
        earlier = password_history(user)[: settings.PASSWORD_HISTORY_COUNT]
        current = getattr(user, "password_hash", "") or ""
        for old_hash in ([current] if current.startswith("pbkdf2_") else []) + earlier:
            if verify_password(pw, old_hash):
                raise ValueError(
                    f"That password was used before. Choose one that is not among the last "
                    f"{settings.PASSWORD_HISTORY_COUNT}."
                )


def password_history(user) -> List[str]:
    try:
        parsed = json.loads(getattr(user, "password_history", None) or "[]")
        return [h for h in parsed if isinstance(h, str)]
    except Exception:
        return []


def set_user_password(user, new_password: str) -> None:
    """Stores a new password hash and remembers the old one for the reuse check."""
    old = getattr(user, "password_hash", "") or ""
    history = password_history(user)
    if old.startswith("pbkdf2_"):
        history.insert(0, old)
    user.password_history = json.dumps(history[: max(settings.PASSWORD_HISTORY_COUNT, 0)]) if history else None
    user.password_hash = hash_password(new_password)
    user.password_changed_at = _now()


def password_is_too_old(user) -> bool:
    if not settings.PASSWORD_MAX_AGE_DAYS:
        return False
    changed = _aware(getattr(user, "password_changed_at", None)) or _aware(getattr(user, "created_at", None))
    return bool(changed and _now() - changed > timedelta(days=settings.PASSWORD_MAX_AGE_DAYS))


# ----------------------------------------------------------------------------------------------------------
# Sessions
# ----------------------------------------------------------------------------------------------------------
_SEEN_WRITE_EVERY = timedelta(seconds=60)


def start_session(user_id: int, ip: Optional[str] = None, lifetime_hours: Optional[int] = None, db=None) -> Tuple[str, datetime]:
    """Creates the server-side record of a new session and returns (session id, when it expires)."""
    from app.database import get_db_context
    from app.models import UserSession
    session_id = secrets.token_urlsafe(24)
    now = _now()
    expires = now + timedelta(hours=lifetime_hours or settings.SESSION_LIFETIME_HOURS)
    row = dict(id=session_id, user_id=user_id, created_at=now, last_seen_at=now, expires_at=expires,
               ip_address=(ip or "")[:64] or None)
    if db is not None:
        db.add(UserSession(**row))
        db.flush()
    else:
        with get_db_context() as own:
            own.add(UserSession(**row))
            if random.random() < 0.02:
                # Old rows are evidence for a while, then only bulk.
                own.query(UserSession).filter(UserSession.expires_at < now - timedelta(days=30)).delete(synchronize_session=False)
    return session_id, expires


def check_session(db, session_id: Optional[str], user_id: int, counts_as_activity: bool = True) -> None:
    """Refuses (401) a token whose session has ended, expired, gone idle or never existed."""
    from app.models import UserSession
    unauthorized = lambda detail: HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=detail)  # noqa: E731
    if not session_id:
        raise unauthorized("Invalid or expired session token.")
    row = db.query(UserSession).filter(UserSession.id == str(session_id)).first()
    if row is None or row.user_id != user_id:
        raise unauthorized("Invalid or expired session token.")
    if row.ended_at is not None:
        if row.ended_reason == "idle":
            raise unauthorized(
                f"Session ended after {settings.SESSION_IDLE_TIMEOUT_MINUTES} minutes of inactivity. Sign in again."
            )
        raise unauthorized("This session has ended (signed out, or the account's password or access changed). Sign in again.")
    now = _now()
    if _aware(row.expires_at) <= now:
        raise unauthorized("Invalid or expired session token.")
    idle_minutes = settings.SESSION_IDLE_TIMEOUT_MINUTES
    last_seen = _aware(row.last_seen_at) or now
    if idle_minutes and now - last_seen > timedelta(minutes=idle_minutes):
        db.query(UserSession).filter(UserSession.id == row.id, UserSession.ended_at.is_(None)).update(
            {"ended_at": now, "ended_reason": "idle"}, synchronize_session=False)
        db.commit()
        raise unauthorized(f"Session ended after {idle_minutes} minutes of inactivity. Sign in again.")
    if counts_as_activity and now - last_seen >= _SEEN_WRITE_EVERY:
        db.query(UserSession).filter(UserSession.id == row.id).update({"last_seen_at": now}, synchronize_session=False)
        db.commit()


def end_session(db, session_id: Optional[str], reason: str = "signed_out") -> None:
    from app.models import UserSession
    if session_id:
        db.query(UserSession).filter(UserSession.id == str(session_id), UserSession.ended_at.is_(None)).update(
            {"ended_at": _now(), "ended_reason": reason[:40]}, synchronize_session=False)


def end_all_sessions(db, user_id: int, reason: str = "access_changed") -> None:
    from app.models import UserSession
    db.query(UserSession).filter(UserSession.user_id == user_id, UserSession.ended_at.is_(None)).update(
        {"ended_at": _now(), "ended_reason": reason[:40]}, synchronize_session=False)


# ----------------------------------------------------------------------------------------------------------
# Failed sign-in lockout
# ----------------------------------------------------------------------------------------------------------
class LoginThrottle:
    """
    After LOGIN_MAX_FAILURES failed sign-ins for one account from one address within LOGIN_LOCKOUT_SECONDS,
    further attempts from that pair are refused (even with the right password) until the window passes. An
    address is also capped across all accounts (4x), and an account across all addresses
    (LOGIN_ACCOUNT_MAX_FAILURES), which bounds guessing from many addresses at once.

    Each method takes the request's database session when there is one; without it, it opens its own.
    """

    @staticmethod
    def _keys(ip: Optional[str], username: str) -> List[Tuple[str, int]]:
        addr = (ip or "unknown")[:64]
        acct = account_key(username)
        keys = [(f"pair:{addr}|{acct}", settings.LOGIN_MAX_FAILURES), (f"addr:{addr}", settings.LOGIN_MAX_FAILURES * 4)]
        if settings.LOGIN_ACCOUNT_MAX_FAILURES:
            keys.append((f"acct:{acct}", settings.LOGIN_ACCOUNT_MAX_FAILURES))
        return keys

    @staticmethod
    def _locked_for(row, limit: int, now: datetime) -> int:
        if row is None or (row.failures or 0) < limit or row.last_failure_at is None:
            return 0
        elapsed = (now - _aware(row.last_failure_at)).total_seconds()
        return max(1, int(settings.LOGIN_LOCKOUT_SECONDS - elapsed)) if elapsed <= settings.LOGIN_LOCKOUT_SECONDS else 0

    def _tripped(self, db, ip: Optional[str], username: str):
        """(row, seconds to wait) of the first counter that currently locks this attempt out, or (None, 0)."""
        from app.models import LoginThrottleState
        now = _now()
        for key, limit in self._keys(ip, username):
            row = db.query(LoginThrottleState).filter(LoginThrottleState.key == key).first()
            wait = self._locked_for(row, limit, now)
            if wait:
                return row, wait
        return None, 0

    @staticmethod
    def _run(db, work, fallback, what: str):
        """Runs `work(session)` and commits, on the caller's session or on one of its own."""
        from app.database import get_db_context
        try:
            if db is not None:
                result = work(db)
                db.commit()
                return result
            with get_db_context() as own:
                return work(own)
        except Exception as exc:
            logger.error("Sign-in lockout state could not be %s: %s", what, exc)
            try:
                if db is not None:
                    db.rollback()
            except Exception:
                pass
            return fallback

    def retry_after(self, ip: Optional[str], username: str, db=None) -> int:
        """Seconds the caller must wait (0 = allowed)."""
        return self._run(db, lambda s: self._tripped(s, ip, username)[1], 0, "read")

    def first_report(self, ip: Optional[str], username: str, db=None) -> bool:
        """
        True once per lockout. Refused attempts during a lockout are written to the audit trail once, keyed on
        the counter that tripped: when it is the address that is locked, trying a new made-up account name each
        time does not produce a new audit row each time.
        """
        def work(session) -> bool:
            row, wait = self._tripped(session, ip, username)
            if row is None or not wait:
                return False
            if row.reported_at is not None and _aware(row.reported_at) >= _aware(row.last_failure_at):
                return False
            row.reported_at = _now()
            return True
        return self._run(db, work, False, "updated")

    def record_failure(self, ip: Optional[str], username: str, db=None) -> None:
        from app.models import LoginThrottleState
        now = _now()
        window = timedelta(seconds=settings.LOGIN_LOCKOUT_SECONDS)

        def work(session) -> None:
            for key, _limit in self._keys(ip, username):
                row = session.query(LoginThrottleState).filter(LoginThrottleState.key == key).first()
                if row is None:
                    session.add(LoginThrottleState(key=key, failures=1, last_failure_at=now))
                elif row.last_failure_at is None or now - _aware(row.last_failure_at) > window:
                    row.failures, row.last_failure_at, row.reported_at = 1, now, None
                else:
                    row.failures, row.last_failure_at = (row.failures or 0) + 1, now
            if random.random() < 0.05:
                session.query(LoginThrottleState).filter(
                    LoginThrottleState.last_failure_at < now - 4 * window).delete(synchronize_session=False)
        self._run(db, work, None, "counted")

    def reset(self, ip: Optional[str], username: str, db=None) -> None:
        """A successful sign-in clears the pair's and the account's counters (not the address's)."""
        from app.models import LoginThrottleState
        keys = [k for k, _ in self._keys(ip, username) if not k.startswith("addr:")]
        self._run(
            db,
            lambda s: s.query(LoginThrottleState).filter(LoginThrottleState.key.in_(keys)).delete(synchronize_session=False),
            None, "cleared",
        )

    def clear_all(self, db=None) -> None:
        """For tests and for an administrator lifting every lockout."""
        from app.models import LoginThrottleState
        self._run(db, lambda s: s.query(LoginThrottleState).delete(synchronize_session=False), None, "cleared")


login_throttle = LoginThrottle()


# ----------------------------------------------------------------------------------------------------------
# One-time values (live-output tickets, signed agent requests)
# ----------------------------------------------------------------------------------------------------------
def consume_one_time_value(value: str, ttl_seconds: float, db=None) -> bool:
    """
    True the first time a value is presented, False every time after, across every process and across
    restarts (the values are rows in agent_nonces until they expire). Used so that a live-output ticket or a
    signed agent request that someone captured cannot be used a second time.
    """
    from sqlalchemy.exc import IntegrityError
    from app.database import SessionLocal
    from app.models import AgentNonce
    key = value if len(value) <= 80 else hashlib.sha256(value.encode("utf-8")).hexdigest()
    now = _now()
    if db is not None:
        # The caller's own session (a request's): the value is recorded in the database that request uses.
        try:
            with db.begin_nested():
                db.add(AgentNonce(nonce=key, expires_at=now + timedelta(seconds=ttl_seconds)))
                db.flush()
            db.commit()
            return True
        except IntegrityError:
            db.rollback()
            return False
    db = SessionLocal()
    try:
        if random.random() < 0.05:
            db.query(AgentNonce).filter(AgentNonce.expires_at < now).delete(synchronize_session=False)
            db.commit()
        db.add(AgentNonce(nonce=key, expires_at=now + timedelta(seconds=ttl_seconds)))
        db.commit()
        return True
    except IntegrityError:
        db.rollback()
        return False
    finally:
        db.close()


# ----------------------------------------------------------------------------------------------------------
# One-time codes (RFC 6238 TOTP, 30-second steps, 6 digits, SHA-1 as authenticator apps expect)
# ----------------------------------------------------------------------------------------------------------
TOTP_STEP_SECONDS = 30


def totp_new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def totp_code(secret_b32: str, step: int) -> str:
    key = base64.b32decode(secret_b32.strip().replace(" ", "").upper())
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{number % 1_000_000:06d}"


def totp_verify(secret_b32: str, code: Optional[str], last_step: Optional[int] = None,
                now: Optional[float] = None) -> Optional[int]:
    """
    The time step a code matches (this step, or one either side for clock drift), or None. A step at or before
    `last_step` is refused, so a code that was just used cannot be used again.
    """
    digits = "".join(ch for ch in (code or "") if ch.isdigit())
    if len(digits) != 6:
        return None
    current = int((time.time() if now is None else now) // TOTP_STEP_SECONDS)
    for step in (current, current - 1, current + 1):
        if last_step is not None and step <= last_step:
            continue
        try:
            if hmac.compare_digest(totp_code(secret_b32, step), digits):
                return step
        except Exception:
            return None
    return None


def totp_uri(secret_b32: str, username: str) -> str:
    issuer = settings.APP_NAME or "NexusOrchestrator"
    return (f"otpauth://totp/{quote(issuer)}:{quote(username)}?secret={secret_b32}&issuer={quote(issuer)}"
            f"&algorithm=SHA1&digits=6&period={TOTP_STEP_SECONDS}")
