"""
The licence key code lives in ONE place: app/license.py. This module only imports it, so the verification
code and the public key cannot drift between the app and the vendor-side licensing service.

In the repository it is loaded straight from ../../../app/license.py. The Lambda package is built outside the
repository layout, so the build step must place a copy of app/license.py next to this file as
``_license_impl.py`` (see licensing_service/README.md); it is used only when the repository file is absent.
"""
import importlib.util
import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_CANDIDATES = (_HERE.parent.parent / "app" / "license.py", _HERE / "_license_impl.py")


def _load():
    for path in _CANDIDATES:
        if path.is_file():
            spec = importlib.util.spec_from_file_location("nexus_license_impl", path)
            module = importlib.util.module_from_spec(spec)
            sys.modules[spec.name] = module  # dataclasses need the module registered while it executes
            spec.loader.exec_module(module)
            return module
    raise ImportError("app/license.py (or a packaged _license_impl.py copy of it) is required by license_core")


_impl = _load()
globals().update({k: v for k, v in vars(_impl).items() if not (k.startswith("__") and k.endswith("__"))})
