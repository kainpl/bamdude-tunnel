"""Install a built wheel into this interpreter and test what was installed, not the source tree.

In CI, SUMS holds the checksums the build gave out: the wheel tested here is the one released later.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
from pathlib import Path

from build_wheels import ROOT, TARGETS, package_version


def main() -> None:
    wheel = ROOT / "dist" / f"bamdude_tunnel-{package_version()}-py3-none-{TARGETS[sys.argv[1]][3]}.whl"
    if sums := os.environ.get("SUMS"):
        line = f"{hashlib.sha256(wheel.read_bytes()).hexdigest()}  {wheel.name}"
        if line not in sums.splitlines():
            raise SystemExit(f"This is not the wheel that was built: {line}")
    pip = [sys.executable, "-m", "pip", "install", "--disable-pip-version-check"]
    subprocess.run([*pip, "--force-reinstall", str(wheel), "pytest>=8,<10"], check=True)

    import bamdude_tunnel

    if "site-packages" not in Path(bamdude_tunnel.__file__).parts:
        raise SystemExit(f"This is not the installed package: {bamdude_tunnel.__file__}")
    print(f"Installed {bamdude_tunnel.tunnel_version()}: {bamdude_tunnel.binary_path()}", flush=True)
    subprocess.run([sys.executable, "-m", "pytest", "tests", "-q", "-p", "no:cacheprovider"], cwd=ROOT, check=True)


if __name__ == "__main__":
    main()
