"""Starts the app for a local UI check against a THROWAWAY database (never the real
scheduler.db, .env keys or admin password file). Used by .claude/launch.json."""
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
tmp = Path(tempfile.mkdtemp(prefix="nexus_preview_"))
os.environ.update({
    "DATABASE_URL": "sqlite:///" + (tmp / "preview.db").as_posix(),
    "DEFAULT_ADMIN_PASSWORD": "Preview-Only-Admin-Pw-1",
    "ENCRYPTION_MASTER_KEY": "cHJldmlldy1vbmx5LWtleS0wMTIzNDU2Nzg5YWJjZGVmMDE=",
    "AUTH_SECRET_KEY": "preview-only-signing-key-0123456789abcdef0123456789abcdef",
    "AUTH_REQUIRED": "false",
    "APP_ENV": "development",
    "HOST": "127.0.0.1",
    "SMTP_ENABLED": "false",
    "SMS_ENABLED": "false",
    "LICENSE_ENFORCEMENT": "false",
})
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)
import uvicorn  # noqa: E402

uvicorn.run("app.main:app", host="127.0.0.1", port=8099, workers=1)
