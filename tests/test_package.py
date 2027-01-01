"""What a farm gets: the installed wheel, not the source tree. scripts/install_and_test.py runs this."""

import hashlib
import json
import subprocess
from pathlib import Path

import bamdude_tunnel


def run(*args: str, stdin: str = "") -> tuple[int, dict, str]:
    done = subprocess.run(
        [str(bamdude_tunnel.binary_path()), *args], input=stdin, capture_output=True, text=True, timeout=60, check=False
    )
    return done.returncode, json.loads(done.stdout), done.stdout + done.stderr


def test_the_program_names_its_versions():
    code, row, _ = run("--version")
    assert code == 0
    assert row == {"version": bamdude_tunnel.tunnel_version(), "cloudflared": bamdude_tunnel.cloudflared_version()}
    assert bamdude_tunnel.tunnel_version().startswith(bamdude_tunnel.cloudflared_version() + ".")


def test_a_foreign_address_is_refused():
    code, row, _ = run("--origin", "http://192.168.0.1:80")
    assert (code, row["event"], row["code"]) == (64, "failed", "bad_origin")


def test_no_key_is_an_error():
    code, row, _ = run("--origin", "http://127.0.0.1:8000")
    assert (code, row["event"], row["code"]) == (64, "failed", "no_token")


def test_a_wrong_key_is_not_echoed():
    code, row, printed = run("--origin", "http://127.0.0.1:8000", stdin="c2VjcmV0\n")
    assert (code, row["event"], row["code"]) == (64, "failed", "bad_token")
    assert "c2VjcmV0" not in printed and "secret" not in printed


def test_licences_travel_with_the_program():
    package = Path(bamdude_tunnel.__file__).parent
    manifest = json.loads((package / "build_manifest.json").read_text(encoding="utf-8"))
    names = {module["module"] for module in manifest["go_modules"]}
    assert {"github.com/cloudflare/cloudflared", "github.com/cloudflare/quic-go"} <= names
    for module in manifest["go_modules"]:
        text = (package / module["license_file"]).read_bytes()
        assert len(text) > 200, module["module"]
        assert hashlib.sha256(text).hexdigest() == module["license_sha256"], module["module"]
    assert "Go Authors" in (package / "licenses" / "go_standard_library.txt").read_text(encoding="utf-8")
