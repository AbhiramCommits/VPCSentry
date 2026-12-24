"""Shared helpers for VPCSentry tools (paths and external binaries)."""
from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "evidence"
REPORTS = ROOT / "reports"
DETECTION = ROOT / "detection"

# tshark is not always linked into PATH on macOS (Homebrew ships the Wireshark
# app bundle instead). Resolve it from PATH, an override, or the app bundle.
_TSHARK_CANDIDATES = [
    "/Applications/Wireshark.app/Contents/MacOS/tshark",
    str(Path.home() / "Applications/Wireshark.app/Contents/MacOS/tshark"),
    "/opt/homebrew/bin/tshark",
    "/usr/local/bin/tshark",
    "/usr/bin/tshark",
]


def find_binary(name: str, env_var: str | None = None, extra: list[str] | None = None) -> str:
    """Return an executable path or raise a helpful error."""
    if env_var and os.environ.get(env_var):
        return os.environ[env_var]
    found = shutil.which(name)
    if found:
        return found
    for candidate in extra or []:
        if Path(candidate).is_file() and os.access(candidate, os.X_OK):
            return candidate
    raise FileNotFoundError(
        f"required binary not found: {name}. Install it or set {env_var or name.upper()}."
    )


def find_tshark() -> str:
    return find_binary("tshark", "TSHARK", _TSHARK_CANDIDATES)


def repo_path(path: Path | str) -> str:
    """Path to put in a report: relative to the repo, or just the name if outside it."""
    path = Path(path).resolve()
    return path.relative_to(ROOT).as_posix() if path.is_relative_to(ROOT) else path.name


def write_json(path: Path | str, payload: Any) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))
