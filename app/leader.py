"""
Single-scheduler lease.

The scheduler runs inside the web process, so two processes pointed at one database would each fire every
schedule, file trigger and queued run, and each would mark the other's running jobs as crashed. This module makes
"exactly one scheduler" a rule the code enforces instead of a deployment convention.

How it works: one row in system_state names the instance that currently schedules, with a counter it bumps every
few seconds. Taking or renewing the lease is a single conditional UPDATE (compare-and-swap on the row's exact
previous value), which is atomic on both SQLite and PostgreSQL. Every other instance stays on standby: it serves
the web console and API, runs nothing, and takes over only when it has watched the row stay unchanged for the
whole lease period. That check uses the standby's own monotonic clock, so it does not depend on the two machines'
clocks agreeing.

The holder renews from a plain thread, not from the event loop, so a busy or briefly blocked event loop cannot
make it look dead.
"""
from __future__ import annotations

import ctypes
import json
import logging
import os
import socket
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Optional, Tuple

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app.config import settings
from app.database import SessionLocal

logger = logging.getLogger("scheduler.leader")

LEASE_KEY = "scheduler_leader"
IS_WINDOWS = os.name == "nt"


def _process_alive(pid: int) -> bool:
    """Best effort. Any doubt counts as alive, which only means waiting out the lease instead of taking over."""
    if pid <= 0:
        return True
    if pid == os.getpid():
        return True
    try:
        if IS_WINDOWS:
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            STILL_ACTIVE = 259
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
            kernel32.OpenProcess.restype = ctypes.c_void_p
            kernel32.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
            kernel32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
            kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
            handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if not handle:
                # 87 = no such process. Anything else (5 = access denied) means it exists.
                return ctypes.get_last_error() != 87  # type: ignore[attr-defined]
            try:
                code = ctypes.c_ulong()
                if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                    return True
                return code.value == STILL_ACTIVE
            finally:
                kernel32.CloseHandle(handle)
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except Exception:
        return True


class SchedulerLease:
    def __init__(self, ttl_seconds: Optional[int] = None):
        self.ttl = max(5, int(ttl_seconds if ttl_seconds is not None else settings.SCHEDULER_LEASE_TTL_SECONDS))
        self.host = socket.gethostname()
        self.pid = os.getpid()
        self.instance_id = f"{self.host}:{self.pid}:{uuid.uuid4().hex[:8]}"
        self.lost = threading.Event()
        self.held = False
        self._value: Optional[str] = None      # exact row value we last wrote
        self._beat = 0
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        # Standby bookkeeping: the foreign value we are watching, and when we first saw it.
        self._watched: Optional[str] = None
        self._watched_since = 0.0
        self.holder_description = ""

    # ------------------------------------------------------------------ row access
    def _new_value(self) -> str:
        self._beat += 1
        return json.dumps({
            "instance": self.instance_id, "host": self.host, "pid": self.pid, "beat": self._beat,
            "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }, separators=(",", ":"))

    @staticmethod
    def _read(db) -> Optional[str]:
        row = db.execute(text("SELECT value FROM system_state WHERE key = :k"), {"k": LEASE_KEY}).first()
        return None if row is None else (row[0] or "")

    @staticmethod
    def _swap(db, old: str, new: str) -> bool:
        """Compare-and-swap: writes `new` only if the row still holds exactly `old`."""
        result = db.execute(
            text("UPDATE system_state SET value = :new, updated_at = :now WHERE key = :k AND value = :old"),
            {"new": new, "old": old, "k": LEASE_KEY, "now": datetime.now(timezone.utc)},
        )
        db.commit()
        return result.rowcount == 1

    # ------------------------------------------------------------------ acquire / renew / release
    def try_acquire(self) -> Tuple[bool, str]:
        """One attempt to become the scheduler. Returns (acquired, why_not)."""
        db = SessionLocal()
        try:
            current = self._read(db)
            new = self._new_value()
            if current is None:
                try:
                    db.execute(
                        text("INSERT INTO system_state (key, value, updated_at) VALUES (:k, :v, :now)"),
                        {"k": LEASE_KEY, "v": new, "now": datetime.now(timezone.utc)},
                    )
                    db.commit()
                except IntegrityError:
                    db.rollback()
                    return False, "another instance took the lease at the same moment"
                return self._acquired(new, "no scheduler was registered")

            holder = {}
            try:
                holder = json.loads(current) if current else {}
            except ValueError:
                holder = {}

            if not holder:  # released cleanly, or unreadable
                reason = "the previous scheduler shut down cleanly"
            elif holder.get("instance") == self.instance_id:
                reason = "this instance already held it"
            else:
                desc = f"{holder.get('instance', '?')} (last renewed {holder.get('at', '?')})"
                self.holder_description = desc
                same_host_dead = holder.get("host") == self.host and not _process_alive(int(holder.get("pid") or 0))
                if same_host_dead:
                    reason = f"the previous scheduler {desc} is no longer running on this machine"
                else:
                    now = time.monotonic()
                    if current != self._watched:
                        self._watched, self._watched_since = current, now
                    waited = now - self._watched_since
                    if waited < self.ttl:
                        return False, f"scheduler {desc} holds the lease; taking over in {int(self.ttl - waited)}s if it stays silent"
                    reason = f"scheduler {desc} has not renewed its lease for {int(waited)}s"

            if not self._swap(db, current, new):
                self._watched = None
                return False, "the lease changed while taking it"
            return self._acquired(new, reason)
        except Exception as exc:
            try:
                db.rollback()
            except Exception:
                pass
            return False, f"could not read the lease: {exc}"
        finally:
            db.close()

    def _acquired(self, value: str, reason: str) -> Tuple[bool, str]:
        self._value = value
        self.held = True
        self.lost.clear()
        self._watched = None
        self.holder_description = self.instance_id
        return True, reason

    def start_heartbeat(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._heartbeat, name="scheduler-lease", daemon=True)
        self._thread.start()

    def _heartbeat(self) -> None:
        interval = max(1.0, self.ttl / 6.0)
        last_ok = time.monotonic()
        while not self._stop.wait(interval):
            try:
                db = SessionLocal()
                try:
                    new = self._new_value()
                    if self._swap(db, self._value or "", new):
                        self._value = new
                        last_ok = time.monotonic()
                        continue
                    current = self._read(db)
                finally:
                    db.close()
                logger.error("Scheduler lease was taken by another instance (%s).", (current or "")[:200])
                self._lose()
                return
            except Exception as exc:
                # The database is unreachable. Once we have been unable to renew for most of the lease period we
                # can no longer assume we hold it: a standby may be about to take over.
                if time.monotonic() - last_ok > self.ttl * 0.75:
                    logger.error("Scheduler lease could not be renewed for %ds (%s).", int(time.monotonic() - last_ok), exc)
                    self._lose()
                    return
                logger.warning("Scheduler lease renewal failed, retrying: %s", exc)

    def _lose(self) -> None:
        self.held = False
        self.lost.set()

    def release(self) -> None:
        """Clean shutdown: hand the lease back so the next start does not have to wait for it to expire."""
        self._stop.set()
        thread = self._thread
        if thread and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=5)
        self._thread = None
        if not self.held:
            return
        self.held = False
        try:
            db = SessionLocal()
            try:
                self._swap(db, self._value or "", "")
            finally:
                db.close()
        except Exception as exc:
            logger.warning("Could not release the scheduler lease: %s", exc)

    def reset_after_loss(self) -> None:
        self._stop.set()
        self._thread = None
        self.lost.clear()
        self.held = False
        self._watched = None
