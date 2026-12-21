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
make it look dead. Three things keep that from hiding a real problem:

  - is_current(): the holder itself only counts the lease as good for 0.75 of the lease period after its last
    successful renewal. The scheduler asks before it starts anything, so a renewal that hangs (a dead
    connection that never errors) stops new work without waiting for the hung call to return.
  - note_progress(): the scheduler stamps each time its schedule loop goes round. While that stamp is old the
    heartbeat stops renewing: a scheduler that is stuck no longer looks alive to a standby.
  - a failed renewal is not at once "lost". Running scripts do not need the database, so on a single server a
    database outage no longer kills every running job. The lease counts as lost only when another instance has
    really taken it, or when a standby exists (it announces itself) and renewal has failed for long enough that
    the standby is about to treat our runs as abandoned.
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
from typing import Any, Dict, Optional, Tuple

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app.config import settings
from app.database import SessionLocal

logger = logging.getLogger("scheduler.leader")

LEASE_KEY = "scheduler_leader"
STANDBY_KEY = "scheduler_standby"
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


def machine_identity() -> str:
    """
    What makes "the same machine" for the dead-process shortcut. A host name alone is not enough: cloned
    virtual machines and containers started from one image share it, and a process id that does not exist
    HERE says nothing about a process on the other one. Windows: the machine GUID. Linux: the boot id plus
    the process-id namespace (two containers on one host differ in the second).
    """
    parts = [socket.gethostname()]
    try:
        if IS_WINDOWS:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography") as key:
                parts.append(str(winreg.QueryValueEx(key, "MachineGuid")[0]))
        else:
            for path in ("/proc/sys/kernel/random/boot_id", "/etc/machine-id"):
                try:
                    with open(path, "r", encoding="ascii") as handle:
                        parts.append(handle.read().strip())
                        break
                except OSError:
                    continue
            try:
                parts.append(os.readlink("/proc/self/ns/pid"))
            except OSError:
                pass
    except Exception:
        pass
    return "|".join(parts)


class SchedulerLease:
    def __init__(self, ttl_seconds: Optional[int] = None):
        self.ttl = max(5, int(ttl_seconds if ttl_seconds is not None else settings.SCHEDULER_LEASE_TTL_SECONDS))
        self.host = socket.gethostname()
        self.machine = machine_identity()
        self.pid = os.getpid()
        self.instance_id = f"{self.host}:{self.pid}:{uuid.uuid4().hex[:8]}"
        # Another instance holds the lease (or is about to act as if it did): stop everything here.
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
        # How the lease was last taken: fresh / released / own / same_host_dead / expired. After "expired" the
        # previous holder may still be alive and running jobs it has not been able to record.
        self.acquire_kind = ""
        self.acquired_monotonic = 0.0
        # Holder bookkeeping.
        self._last_renewal = 0.0               # monotonic time of the last successful renewal
        self._suspended_logged = False
        self._progress = time.monotonic()      # last time the schedule loop went round
        self._progress_limit: Optional[float] = None
        self._standby_value: Optional[str] = None
        self._standby_changed = 0.0            # monotonic time the standby marker last changed
        self._last_standby_note = 0.0

    # ------------------------------------------------------------------ row access
    def _new_value(self) -> str:
        self._beat += 1
        return json.dumps({
            "instance": self.instance_id, "host": self.host, "machine": self.machine, "pid": self.pid,
            "beat": self._beat, "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }, separators=(",", ":"))

    @staticmethod
    def _read(db, key: str = LEASE_KEY) -> Optional[str]:
        row = db.execute(text("SELECT value FROM system_state WHERE key = :k"), {"k": key}).first()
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

    def _announce_standby(self, db) -> None:
        """A standby says "I exist" in its own row, so the holder knows a takeover is possible."""
        now = time.monotonic()
        if now - self._last_standby_note < max(2.0, self.ttl / 6.0):
            return
        self._last_standby_note = now
        value = json.dumps({"instance": self.instance_id, "at": datetime.now(timezone.utc).isoformat(timespec="seconds")})
        try:
            updated = db.execute(
                text("UPDATE system_state SET value = :v, updated_at = :now WHERE key = :k"),
                {"v": value, "k": STANDBY_KEY, "now": datetime.now(timezone.utc)},
            )
            if updated.rowcount == 0:
                db.execute(
                    text("INSERT INTO system_state (key, value, updated_at) VALUES (:k, :v, :now)"),
                    {"k": STANDBY_KEY, "v": value, "now": datetime.now(timezone.utc)},
                )
            db.commit()
        except Exception:
            db.rollback()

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
                return self._acquired(new, "no scheduler was registered", "fresh")

            holder: Dict[str, Any] = {}
            try:
                holder = json.loads(current) if current else {}
            except ValueError:
                holder = {}

            if not holder:  # released cleanly, or unreadable
                reason, kind = "the previous scheduler shut down cleanly", "released"
            elif holder.get("instance") == self.instance_id:
                reason, kind = "this instance already held it", "own"
            else:
                desc = f"{holder.get('instance', '?')} (last renewed {holder.get('at', '?')})"
                self.holder_description = desc
                same_machine = (
                    holder.get("host") == self.host
                    and bool(holder.get("machine")) and holder.get("machine") == self.machine
                )
                if same_machine and not _process_alive(int(holder.get("pid") or 0)):
                    reason, kind = f"the previous scheduler {desc} is no longer running on this machine", "same_host_dead"
                else:
                    now = time.monotonic()
                    if current != self._watched:
                        self._watched, self._watched_since = current, now
                    waited = now - self._watched_since
                    if waited < self.ttl:
                        self._announce_standby(db)
                        return False, f"scheduler {desc} holds the lease; taking over in {int(self.ttl - waited)}s if it stays silent"
                    reason, kind = f"scheduler {desc} has not renewed its lease for {int(waited)}s", "expired"

            if not self._swap(db, current, new):
                self._watched = None
                return False, "the lease changed while taking it"
            return self._acquired(new, reason, kind)
        except Exception as exc:
            try:
                db.rollback()
            except Exception:
                pass
            return False, f"could not read the lease: {exc}"
        finally:
            db.close()

    def _acquired(self, value: str, reason: str, kind: str) -> Tuple[bool, str]:
        self._value = value
        self.held = True
        self.lost.clear()
        self._watched = None
        self.holder_description = self.instance_id
        self.acquire_kind = kind
        now = time.monotonic()
        self.acquired_monotonic = now
        self._last_renewal = now
        self._progress = now
        self._suspended_logged = False
        return True, reason

    # ------------------------------------------------------------------ what the scheduler asks
    def is_current(self) -> bool:
        """
        True while this instance can still take it that it holds the lease: it was renewed within 0.75 of the
        lease period. Checked before any new work is started, so a renewal that hangs or keeps failing stops
        new work at once, without waiting for the hung call to return.
        """
        return self.held and not self.lost.is_set() and (time.monotonic() - self._last_renewal) < self.ttl * 0.75

    def note_progress(self, stall_limit_seconds: Optional[float] = None) -> None:
        """Called each time the schedule loop goes round. See _heartbeat."""
        self._progress = time.monotonic()
        if stall_limit_seconds is not None:
            self._progress_limit = stall_limit_seconds

    def standby_seen_recently(self) -> bool:
        return self._standby_changed > 0 and (time.monotonic() - self._standby_changed) < self.ttl * 3

    def seconds_since_renewal(self) -> float:
        return time.monotonic() - self._last_renewal

    def start_heartbeat(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._heartbeat, name="scheduler-lease", daemon=True)
        self._thread.start()

    def _note_standby(self, db) -> None:
        try:
            value = self._read(db, STANDBY_KEY)
        except Exception:
            return
        if value and value != self._standby_value:
            # The first value read may be a leftover from long ago; only a CHANGE proves a standby is alive now.
            if self._standby_value is not None:
                self._standby_changed = time.monotonic()
            self._standby_value = value
        elif value is None or value == "":
            self._standby_value = value or ""

    def _heartbeat(self) -> None:
        interval = max(1.0, self.ttl / 6.0)
        while not self._stop.wait(interval):
            # A scheduler whose loop has stopped turning must not keep looking alive: stop renewing until it
            # moves again. Nothing is declared lost here; if a standby takes over meanwhile, the next renewal
            # attempt finds the row changed and that is the loss.
            if self._progress_limit and (time.monotonic() - self._progress) > self._progress_limit:
                if not self._suspended_logged:
                    logger.error(
                        "The schedule loop has not gone round for %ds; the scheduler lease is not being renewed until it does.",
                        int(time.monotonic() - self._progress),
                    )
                    self._suspended_logged = True
                continue
            try:
                db = SessionLocal()
                try:
                    new = self._new_value()
                    if self._swap(db, self._value or "", new):
                        self._renewed(new)
                        self._note_standby(db)
                        continue
                    current = self._read(db)
                    # The row is not what we last wrote. If it still names this instance, an earlier renewal
                    # did reach the database and only its reply was lost: adopt it instead of declaring a loss.
                    holder: Dict[str, Any] = {}
                    try:
                        holder = json.loads(current) if current else {}
                    except ValueError:
                        holder = {}
                    if holder.get("instance") == self.instance_id and self._swap(db, current or "", new):
                        self._renewed(new)
                        continue
                    if not current and self._swap(db, current or "", new):
                        # Released or emptied (not by another scheduler): take it back.
                        self._renewed(new)
                        continue
                finally:
                    db.close()
                logger.error("Scheduler lease was taken by another instance (%s).", (current or "")[:200])
                self._lose()
                return
            except Exception as exc:
                # The database is unreachable. is_current() already stops new work once renewal is overdue.
                # Running scripts are left alone unless a standby exists that will soon treat them as
                # abandoned: then, and only then, they have to be stopped here before it retries them.
                silent = time.monotonic() - self._last_renewal
                if silent > self.ttl * 0.75 and not self._suspended_logged:
                    logger.error(
                        "Scheduler lease could not be renewed for %ds (%s). No new work is started until it can be.",
                        int(silent), exc,
                    )
                    self._suspended_logged = True
                elif silent <= self.ttl * 0.75:
                    logger.warning("Scheduler lease renewal failed, retrying: %s", exc)
                if silent > self.ttl * 1.5 and self.standby_seen_recently():
                    logger.error(
                        "Scheduler lease not renewed for %ds and a standby scheduler is waiting: giving the lease up.",
                        int(silent),
                    )
                    self._lose()
                    return

    def _renewed(self, value: str) -> None:
        self._value = value
        self._last_renewal = time.monotonic()
        if self._suspended_logged:
            logger.info("Scheduler lease renewed again; scheduling resumes.")
            self._suspended_logged = False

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
