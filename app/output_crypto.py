"""
Optional encryption at rest of run output and prompt values (RUN_OUTPUT_ENCRYPTION, finding C135).

job_runs.stdout, job_runs.stderr and job_runs.runtime_params use the EncryptedRunText column type. It looks like
a normal text column to the rest of the code: values are encrypted on the way into the database and decrypted on
the way out, so the API, CSV export, live-output stream, assistant and notifications see plain text.

Encrypted values are the vault's AES-256-GCM envelope (app/vault.py) behind a visible prefix, so encrypted and
plain rows live side by side: turning the setting on or off never loses or hides data, and an old row is simply
read as it was written. The envelope is bound to the field ("job_run:stdout"), so a value copied into another
column does not decrypt there. It cannot be bound to the row: the row id does not exist yet when an insert is
encrypted.

What this costs (also in the guides): the database cannot search encrypted text (SQL LIKE or reporting over
output sees only ciphertext); values are about 1.4x larger; the scheduler rewrites the whole output on each live
sync instead of appending a chunk in SQL (see Scheduler._live_output_update); and a lost master key means lost
output (the run records themselves stay). Script text and variables are not covered.
"""
from __future__ import annotations

import logging
from typing import Optional

from sqlalchemy import Text
from sqlalchemy.types import TypeDecorator

from app.config import settings

logger = logging.getLogger("scheduler.security")

PREFIX = "nxenc1:"
UNREADABLE = "[encrypted output: cannot be decrypted with the configured master key]"


def enabled() -> bool:
    return bool(settings.RUN_OUTPUT_ENCRYPTION)


def _context(field: str) -> str:
    return f"job_run:{field}"


def is_encrypted(value: Optional[str]) -> bool:
    return value is not None and value.startswith(PREFIX)


def encrypt_value(value: Optional[str], field: str) -> Optional[str]:
    if value is None or value == "":
        return value
    from app.vault import vault_crypto    # imported late: vault.py itself imports the models
    token = vault_crypto.encrypt_secret(value, _context(field))
    if token is None:
        raise RuntimeError("Run output could not be encrypted; it was not stored in clear text.")
    return PREFIX + token


def decrypt_value(value: Optional[str], field: str) -> Optional[str]:
    """Plain text for a stored value. A plain (never encrypted) value is returned as it is."""
    if value is None or not is_encrypted(value):
        return value
    from app.vault import vault_crypto
    token = value[len(PREFIX):]
    try:
        return vault_crypto.decrypt_secret(token, _context(field))
    except ValueError:
        if vault_crypto.token_context(token) is None:
            return value     # not one of our envelopes: ordinary text that happens to start with the prefix
        logger.error("A stored run %s could not be decrypted (missing or different master key).", field)
        return UNREADABLE


class EncryptedRunText(TypeDecorator):
    """A Text column that is encrypted at rest while RUN_OUTPUT_ENCRYPTION is on."""
    impl = Text
    cache_ok = True

    def __init__(self, field: str):
        super().__init__()
        self.field = field

    def process_bind_param(self, value, dialect):
        if value is None or not enabled():
            return value
        return encrypt_value(value, self.field)

    def process_result_value(self, value, dialect):
        return decrypt_value(value, self.field)
