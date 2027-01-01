"""Refuse to release wheels that are missing, mislabelled or not what they say they are."""

from __future__ import annotations

import hashlib
import json
import re
import struct
import sys
import zipfile
from pathlib import Path

from build_wheels import CLOUDFLARED, GO_VERSION, ROOT, TARGETS, cloudflared_release, package_version

ELF_MACHINES = {"linux_amd64": 62, "linux_arm64": 183, "linux_armv7": 40}
MACH_CPUS = {"darwin_amd64": 0x01000007, "darwin_arm64": 0x0100000C}


def need(condition: object, wheel: Path, what: str) -> None:
    if not condition:
        raise SystemExit(f"{wheel.name}: {what}")


def macos_floor(program: bytes) -> str:
    """The oldest macOS the program runs on, from its LC_BUILD_VERSION."""
    commands = struct.unpack_from("<I", program, 16)[0]
    at = 32
    for _ in range(commands):
        command, size = struct.unpack_from("<II", program, at)
        if command == 0x32:
            minimum = struct.unpack_from("<I", program, at + 12)[0]
            return f"{minimum >> 16}_{minimum >> 8 & 0xFF}"
        at += size
    return "unknown"


def built_for(target: str, platform: str, program: bytes) -> bool:
    if target in ELF_MACHINES:
        return program[:4] == b"\x7fELF" and struct.unpack_from("<H", program, 18)[0] == ELF_MACHINES[target]
    if target in MACH_CPUS:
        return (
            program[:4] == b"\xcf\xfa\xed\xfe"
            and struct.unpack_from("<I", program, 4)[0] == MACH_CPUS[target]
            and platform.startswith(f"macosx_{macos_floor(program)}_")
        )
    pe = struct.unpack_from("<I", program, 0x3C)[0]
    return program[:2] == b"MZ" and program[pe : pe + 6] == b"PE\0\0\x64\x86"


def verify(target: str, wheel: Path) -> None:
    platform = TARGETS[target][3]
    suffix = ".exe" if target.startswith("windows_") else ""
    program_name = f"bamdude_tunnel/bin/bamdude-tunnel{suffix}"
    with zipfile.ZipFile(wheel) as archive:
        names = archive.namelist()
        need([n for n in names if n.startswith("bamdude_tunnel/bin/")] == [program_name], wheel, "wrong programs")
        program = archive.read(program_name)
        need(built_for(target, platform, program), wheel, "the program is for another platform")
        need(
            archive.getinfo(program_name).external_attr >> 16 & 0o111 or suffix, wheel, "the program is not executable"
        )

        manifest = json.loads(archive.read("bamdude_tunnel/build_manifest.json"))
        expected = {
            "version": package_version(),
            "cloudflared": cloudflared_release(),
            "go": GO_VERSION,
            "target": target,
            "platform_tag": platform,
            "binary_sha256": hashlib.sha256(program).hexdigest(),
        }
        need(expected.items() <= manifest.items(), wheel, "the manifest says something else")

        licences = {"licenses/go_standard_library.txt": manifest["go_license_sha256"]}
        licences |= {module["license_file"]: module["license_sha256"] for module in manifest["go_modules"]}
        need(len(licences) == len(manifest["go_modules"]) + 1, wheel, "two modules share a licence file")
        for name, digest in licences.items():
            need(hashlib.sha256(archive.read(f"bamdude_tunnel/{name}")).hexdigest() == digest, wheel, f"wrong {name}")
        packed = {n.removeprefix("bamdude_tunnel/") for n in names if n.startswith("bamdude_tunnel/licenses/")}
        need(packed == set(licences), wheel, "licence files nobody names")

        linked = {module["module"]: module["version"] for module in manifest["go_modules"]}
        pinned = re.search(re.escape(CLOUDFLARED) + r" (\S+)", (ROOT / "go.mod").read_text(encoding="utf-8"))
        need(pinned and linked.get(CLOUDFLARED) == pinned[1], wheel, "cloudflared is not the one in go.mod")

        info = f"bamdude_tunnel-{package_version()}.dist-info"
        for file, line in (("WHEEL", f"Tag: py3-none-{platform}"), ("METADATA", f"Version: {package_version()}")):
            need(line in archive.read(f"{info}/{file}").decode().splitlines(), wheel, f"{file} does not say {line!r}")
        for name in ("LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md"):
            need(f"{info}/licenses/{name}" in names, wheel, f"no {name}")


def main() -> None:
    directory = Path(sys.argv[1] if len(sys.argv) > 1 else "dist")
    expected = {t: directory / f"bamdude_tunnel-{package_version()}-py3-none-{v[3]}.whl" for t, v in TARGETS.items()}
    if set(directory.glob("*.whl")) != set(expected.values()):
        raise SystemExit(f"Expected exactly these wheels: {sorted(p.name for p in expected.values())}")
    for target, wheel in expected.items():
        verify(target, wheel)
        print(f"OK {wheel.name}")
    sums = [f"{hashlib.sha256(w.read_bytes()).hexdigest()}  {w.name}\n" for w in sorted(expected.values())]
    (directory / "SHA256SUMS").write_text("".join(sums), encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
