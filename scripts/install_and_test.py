"""Install a built wheel into this interpreter and test what was installed, not the source tree."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from build_wheels import ROOT, TARGETS, package_version


def main() -> None:
    wheel = ROOT / "dist" / f"bamdude_tunnel-{package_version()}-py3-none-{TARGETS[sys.argv[1]][3]}.whl"
    pip = [sys.executable, "-m", "pip", "install", "--disable-pip-version-check"]
    subprocess.run([*pip, "--force-reinstall", str(wheel), "pytest>=8,<10"], check=True)

    import bamdude_tunnel

    if "site-packages" not in Path(bamdude_tunnel.__file__).parts:
        raise SystemExit(f"This is not the installed package: {bamdude_tunnel.__file__}")
    print(f"Installed {bamdude_tunnel.tunnel_version()}: {bamdude_tunnel.binary_path()}", flush=True)
    subprocess.run([sys.executable, "-m", "pytest", "tests", "-q", "-p", "no:cacheprovider"], cwd=ROOT, check=True)


if __name__ == "__main__":
    main()
