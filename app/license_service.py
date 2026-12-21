"""Database side of licensing: loads the applied key, caches its status, and tells the scheduler whether to start runs."""
import logging
import time
from typing import Optional

from sqlalchemy.orm import Session

from app import license as L
from app.config import settings
from app.database import get_db_context
from app.models import LicenseKey
from app.security import vault_crypto
from app.vault import PLAIN_LICENSE_PREFIX

logger = logging.getLogger("scheduler.license")

_CACHE_SECONDS = 60
_cache: dict = {"at": 0.0, "status": None}
_last_block_log = 0.0


def license_from_row(row) -> Optional[L.License]:
    """The licence a stored row holds, if it still verifies against the public key (a tampered row is ignored).
    New rows hold the key as it is (it is signed, not secret); rows from earlier releases hold it encrypted."""
    if row is None:
        return None
    try:
        stored = row.encrypted_key or ""
        text = stored[len(PLAIN_LICENSE_PREFIX):] if stored.startswith(PLAIN_LICENSE_PREFIX) else (vault_crypto.decrypt_secret(stored) or "")
        return L.parse_key(text)
    except Exception as exc:
        logger.warning("Stored license key failed verification and is ignored: %s", exc)
        return None


def current_license(db: Session) -> Optional[L.License]:
    """The newest active key that still verifies against the public key."""
    row = db.query(LicenseKey).filter(LicenseKey.is_active == True).order_by(LicenseKey.id.desc()).first()  # noqa: E712
    return license_from_row(row)


def get_status(db: Optional[Session] = None, use_cache: bool = True) -> L.LicenseStatus:
    now = time.time()
    cached = _cache["status"]
    if use_cache and cached is not None and now - _cache["at"] < _CACHE_SECONDS:
        # date-dependent states must roll over at midnight even when cached
        if cached.license is None or cached.days_left is None or L.evaluate(cached.license).state == cached.state:
            return cached
    if db is not None:
        status = L.evaluate(current_license(db))
    else:
        with get_db_context() as session:
            status = L.evaluate(current_license(session))
    _cache["at"], _cache["status"] = now, status
    return status


def invalidate_cache() -> None:
    _cache["at"], _cache["status"] = 0.0, None


def automatic_runs_blocked() -> bool:
    """True only when enforcement is switched on AND the license state stops automatic runs."""
    if not settings.LICENSE_ENFORCEMENT:
        return False
    try:
        blocked = get_status().blocks_automatic_runs
    except Exception as exc:  # never stop production jobs because the license check itself broke
        logger.error("License check failed; allowing runs: %s", exc)
        return False
    global _last_block_log
    if blocked and time.time() - _last_block_log > 600:
        _last_block_log = time.time()
        logger.warning("LICENSE: automatic runs are stopped (%s)", get_status().message)
    return blocked
