"""Compare what this program is built on with cloudflared's own tags.

--pinned  fails when the commit in go.mod is not the one behind the release named in main.go
--newer   prints the newest release when it is newer than ours, and nothing otherwise
"""

from __future__ import annotations

import re
import subprocess
import sys

from build_wheels import CLOUDFLARED, ROOT, cloudflared_release

NUMBER = re.compile(r"\d{4}\.\d+\.\d+")


def tags() -> dict[str, str]:
    """Release number and its commit. An annotated tag is listed twice; the line with ^{} names the commit."""
    listed = subprocess.run(
        ["git", "ls-remote", "--tags", f"https://{CLOUDFLARED}.git"], check=True, text=True, capture_output=True
    ).stdout
    found: dict[str, str] = {}
    for commit, ref in sorted((line.split("\t") for line in listed.splitlines()), key=lambda row: row[1]):
        name = ref.removeprefix("refs/tags/").removesuffix("^{}")
        if NUMBER.fullmatch(name):
            found[name] = commit
    return found


def main() -> None:
    ours, released = cloudflared_release(), tags()
    if "--pinned" in sys.argv:
        pinned = re.search(
            re.escape(CLOUDFLARED) + r" v[\d.]+-\d+-([0-9a-f]{12})", (ROOT / "go.mod").read_text("utf-8")
        )
        if not pinned or not released.get(ours, "").startswith(pinned[1]):
            raise SystemExit(f"go.mod does not name the commit of cloudflared {ours}: {released.get(ours)}")
    if "--newer" in sys.argv:
        newest = max(released, key=lambda name: [int(part) for part in name.split(".")])
        if newest != ours:
            print(newest)


if __name__ == "__main__":
    main()
