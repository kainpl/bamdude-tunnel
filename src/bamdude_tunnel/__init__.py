"""Where the tunnel program is. BamDude starts it and looks after it; there is no manager here."""

import json
import sys
from importlib.metadata import version
from pathlib import Path

__all__ = ["binary_path", "cloudflared_version", "tunnel_version"]

_HERE = Path(__file__).resolve().parent


def binary_path() -> Path:
    path = _HERE / "bin" / ("bamdude-tunnel.exe" if sys.platform == "win32" else "bamdude-tunnel")
    if not path.is_file():
        raise FileNotFoundError(f"This installation of bamdude-tunnel has no program at {path}")
    return path


def tunnel_version() -> str:
    return version("bamdude-tunnel")


def cloudflared_version() -> str:
    """The release of cloudflared the program is built on."""
    return json.loads((_HERE / "build_manifest.json").read_text(encoding="utf-8"))["cloudflared"]
