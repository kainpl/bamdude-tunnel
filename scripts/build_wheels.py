"""Build the program for each target from this source and pack it into a wheel of its own."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GO_VERSION = "go1.27.5"
CLOUDFLARED = "github.com/cloudflare/cloudflared"
# target: GOOS, GOARCH, GOARM, wheel platform. The macOS floor is Go's own; verify_wheels.py reads it from the program.
TARGETS = {
    "linux_amd64": ("linux", "amd64", "", "manylinux_2_17_x86_64"),
    "linux_arm64": ("linux", "arm64", "", "manylinux_2_17_aarch64"),
    "linux_armv7": ("linux", "arm", "7", "manylinux_2_17_armv7l"),
    "darwin_amd64": ("darwin", "amd64", "", "macosx_13_0_x86_64"),
    "darwin_arm64": ("darwin", "arm64", "", "macosx_13_0_arm64"),
    "windows_amd64": ("windows", "amd64", "", "win_amd64"),
}


def package_version() -> str:
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]


def cloudflared_release() -> str:
    """The release named in main.go. The wheel's version is that release and the number of our build."""
    found = re.search(
        r'^const cloudflaredVersion = "([\d.]+)"$', (ROOT / "main.go").read_text(encoding="utf-8"), re.MULTILINE
    )
    if not found:
        raise RuntimeError("main.go does not name the cloudflared release")
    if not re.fullmatch(re.escape(found[1]) + r"\.\d+", package_version()):
        raise RuntimeError(f"Version {package_version()} does not extend cloudflared {found[1]}")
    return found[1]


def go(*args: str, env: dict[str, str] | None = None) -> str:
    done = subprocess.run(
        ["go", *args], cwd=ROOT, env=env, text=True, encoding="utf-8", capture_output=True, check=False
    )
    if done.returncode:
        raise RuntimeError(f"go {' '.join(args)}\n{done.stderr}")
    return done.stdout.strip()


def linked_modules(binary: Path) -> list[tuple[str, str, str]]:
    """Module, version and checksum of everything in the program. A replaced module is named by its replacement."""
    modules: list[tuple[str, str, str]] = []
    for line in go("version", "-m", str(binary)).splitlines():
        kind, *fields = line.strip().split("\t")
        if kind == "=>":
            modules.pop()
        if kind in ("dep", "=>"):
            module, version, checksum = (*fields, "")[:3]
            modules.append((module, version, checksum))
    if unchecked := [module for module, _, checksum in modules if not checksum.startswith("h1:")]:
        raise RuntimeError(f"Modules without a checksum: {unchecked}")
    return modules


def linked_folders(env: dict[str, str]) -> dict[str, tuple[Path, set[Path]]]:
    """For each module its own folder and the folders of the packages the program takes from it."""
    line = "{{with .Module}}{{with .Replace}}{{.Path}}{{else}}{{.Path}}{{end}}\t{{.Dir}}\t{{$.Dir}}{{end}}"
    found: dict[str, tuple[Path, set[Path]]] = {}
    for row in go("list", "-mod=readonly", "-deps", "-f", line, ".", env=env).splitlines():
        if row:
            module, root, folder = row.split("\t")
            found.setdefault(module, (Path(root), set()))[1].add(Path(folder))
    return found


def licence_text(module: str, root: Path, folders: set[Path]) -> str:
    """The licences and notices of the module and of what it carries inside from other projects."""
    above = {folder for start in folders for folder in (start, *start.parents) if folder.is_relative_to(root)} | {root}
    named = re.compile(r"(LICEN[SC]E|COPYING|NOTICE)", re.IGNORECASE)
    files = [p for folder in sorted(above) for p in sorted(folder.iterdir()) if p.is_file() and named.match(p.name)]
    if not any(p.parent == root and not p.name.upper().startswith("NOTICE") for p in files):
        raise RuntimeError(f"No licence file in {module}")
    texts = []
    for p in files:
        where = "" if p.parent == root else f"{p.relative_to(root).as_posix()}:\n\n"
        texts.append(where + p.read_text(encoding="utf-8", errors="replace").strip())
    return "\n\n".join(texts) + "\n"


def mark_executable(wheel: Path, program: str) -> None:
    """Pack the wheel anew with the program's executable bit, which a build on Windows has no way to set on the file."""
    packed = wheel.with_suffix(".tmp")
    with zipfile.ZipFile(wheel) as old, zipfile.ZipFile(packed, "w", zipfile.ZIP_DEFLATED) as new:
        for entry in old.infolist():
            data = old.read(entry)
            if entry.filename == program:
                entry.create_system = 3  # Unix: the upper half of external_attr is a file mode
                entry.external_attr = 0o100755 << 16
            new.writestr(entry, data)
    packed.replace(wheel)


def build(target: str, output: Path) -> Path:
    goos, goarch, goarm, platform = TARGETS[target]
    version = package_version()
    with tempfile.TemporaryDirectory(prefix=f"bamdude-tunnel-{target}-") as temp:
        stage = Path(temp)
        for name in ("pyproject.toml", "setup.py", "README.md", "LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md"):
            shutil.copy2(ROOT / name, stage / name)
        package = stage / "src" / "bamdude_tunnel"
        licences = package / "licenses"
        licences.mkdir(parents=True)
        shutil.copy2(ROOT / "src" / "bamdude_tunnel" / "__init__.py", package)
        binary = package / "bin" / ("bamdude-tunnel.exe" if goos == "windows" else "bamdude-tunnel")

        env = os.environ | {"CGO_ENABLED": "0", "GOOS": goos, "GOARCH": goarch, "GOARM": goarm, "GOTOOLCHAIN": "local"}
        flags = f"-ldflags=-s -w -X main.version={version}"
        go("build", "-mod=readonly", "-trimpath", "-buildvcs=false", flags, "-o", str(binary), ".", env=env)

        def write(name: str, text: str) -> str:
            (licences / name).write_text(text, encoding="utf-8", newline="\n")
            return hashlib.sha256((licences / name).read_bytes()).hexdigest()

        modules, folders = [], linked_folders(env)
        for module, module_version, checksum in linked_modules(binary):
            name = re.sub(r"[/.]", "_", module) + ".txt"
            modules.append(
                {
                    "module": module,
                    "version": module_version,
                    "checksum": checksum,
                    "license_file": f"licenses/{name}",
                    "license_sha256": write(name, licence_text(module, *folders[module])),
                }
            )
        go_licence = (Path(go("env", "GOROOT")) / "LICENSE").read_text(encoding="utf-8")
        manifest = {
            "version": version,
            "cloudflared": cloudflared_release(),
            "go": GO_VERSION,
            "target": target,
            "platform_tag": platform,
            "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
            "go_license_sha256": write("go_standard_library.txt", go_licence),
            "go_modules": modules,
        }
        (package / "build_manifest.json").write_text(
            json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
        subprocess.run(
            [sys.executable, "-m", "build", "--wheel", "--no-isolation", "--outdir", str(output), str(stage)],
            env=os.environ | {"BAMDUDE_TUNNEL_PLATFORM": platform},
            check=True,
            stdout=subprocess.DEVNULL,
        )
    wheel = output / f"bamdude_tunnel-{version}-py3-none-{platform}.whl"
    if not wheel.is_file():
        raise RuntimeError(f"No {wheel.name} was built")
    mark_executable(wheel, f"bamdude_tunnel/bin/{binary.name}")
    return wheel


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("targets", nargs="+", choices=[*TARGETS, "all"])
    parser.add_argument("--output", type=Path, default=ROOT / "dist")
    args = parser.parse_args()
    if go("env", "GOVERSION") != GO_VERSION:
        raise RuntimeError(f"Expected {GO_VERSION}, got {go('env', 'GOVERSION')}")
    cloudflared_release()
    args.output.mkdir(parents=True, exist_ok=True)
    for target in TARGETS if "all" in args.targets else args.targets:
        print(f"Built {build(target, args.output.resolve()).name}", flush=True)


if __name__ == "__main__":
    main()
