#!/usr/bin/env python3
"""
End-to-end verification for Aegis Lab 05 (JWT alg:none Bypass).

Checks that:
  1. the flag is generated at runtime (not hardcoded) and changes on reset;
  2. the guest login flow issues a signed HS256 token that opens /api/me.php
     but is rejected by /admin.php;
  3. solution/exploit.py forges an alg:none admin token, recovers the current
     flag from /admin.php, and /submit.php accepts it;
  4. rotating the flag also rotates the signing secret: the old guest token is
     rejected, the stale flag is rejected, and the exploit recovers the new
     flag without knowing the new secret.

Runs entirely on 127.0.0.1 with the PHP built-in server - no Docker required.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FLAG_RE = re.compile(r"FLAG\{jwt_[0-9a-f]{32}\}")
SERVER_ARGS = ["-d", "display_errors=0", "-d", "log_errors=1", "-d", "opcache.enable=0"]


def php_binary() -> str:
    """Locate a real php executable (handles Windows .bat shims like Herd)."""
    override = os.environ.get("PHP_BINARY")
    if override:
        return override
    found = shutil.which("php")
    if not found:
        raise RuntimeError("PHP CLI not found in PATH. Install PHP 8.1+ or set PHP_BINARY.")
    path = Path(found)
    if path.suffix.lower() in {".bat", ".cmd"}:
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            match = re.search(r'"([^"]*php\.exe)"', line, re.IGNORECASE)
            if match and Path(match.group(1)).is_file():
                return match.group(1)
        raise RuntimeError(f"Could not resolve php.exe from shim {path}. Set PHP_BINARY.")
    return str(path)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def rotate_flag() -> str:
    proc = subprocess.run(
        [php_binary(), str(ROOT / "scripts" / "reset.php")],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    match = FLAG_RE.search(proc.stdout)
    assert match, f"reset.php did not print a flag: {proc.stdout!r}"
    return match.group(0)


def wait_ready(url: str, timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.5) as response:
                if response.status < 500:
                    return
        except Exception:
            time.sleep(0.2)
    raise RuntimeError(f"server did not become ready at {url}")


def http_get(url: str, headers: dict[str, str] | None = None) -> tuple[int, str]:
    request = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def http_post(url: str, fields: dict[str, str]) -> tuple[int, str]:
    data = urllib.parse.urlencode(fields).encode("utf-8")
    request = urllib.request.Request(url, data=data, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def run_exploit(base_url: str, *extra: str) -> dict[str, object]:
    proc = subprocess.run(
        [sys.executable, str(ROOT / "solution" / "exploit.py"), "--url", base_url, "--json", *extra],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return json.loads(proc.stdout.strip().splitlines()[-1])


def main() -> int:
    flag1 = rotate_flag()
    port = free_port()
    base_url = f"http://127.0.0.1:{port}"
    server = subprocess.Popen(
        [php_binary(), *SERVER_ARGS, "-S", f"127.0.0.1:{port}", "-t", "public"],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    try:
        wait_ready(f"{base_url}/index.php")

        # 1. The application renders and issues a signed guest token.
        status, body = http_get(f"{base_url}/index.php")
        assert status == 200 and "Cobalt Console" in body, "landing page did not render"

        status, body = http_post(
            f"{base_url}/api/login.php",
            {"username": "guest", "password": "guest123"},
        )
        assert status == 200, f"guest login failed with HTTP {status}"
        login = json.loads(body)
        guest_token = login["token"]
        assert guest_token.count(".") == 2, "guest token is not a three-part JWT"
        assert login["claims"]["role"] == "guest", "guest token should carry role=guest"

        status, body = http_get(
            f"{base_url}/api/me.php",
            {"Authorization": f"Bearer {guest_token}"},
        )
        assert status == 200, "guest token rejected by /api/me.php"
        assert json.loads(body).get("sub") == "guest", "unexpected guest subject claim"

        status, body = http_get(
            f"{base_url}/admin.php",
            {"Cookie": f"auth_token={guest_token}"},
        )
        assert status == 403 and not FLAG_RE.search(body), "guest token must not unlock /admin.php"

        status, body = http_get(f"{base_url}/admin.php")
        assert status == 401, "anonymous request to /admin.php should return 401"

        # 2. The exploit forges an alg:none admin token, recovers the flag and submits it.
        result = run_exploit(base_url, "--submit")
        assert result["flag"] == flag1, f"expected {flag1}, got {result['flag']}"
        assert result["submitted"] is True, "valid flag was rejected by /submit.php"

        status, body = http_get(
            f"{base_url}/api/me.php",
            {"Authorization": f"Bearer {result['token']}"},
        )
        assert status == 200 and json.loads(body).get("role") == "admin", (
            "forged alg:none token was not accepted by /api/me.php"
        )

        # 3. Rotating invalidates the old guest token and flag; the exploit still works.
        flag2 = rotate_flag()
        assert flag2 != flag1, "flag did not change after rotation"

        status, body = http_get(
            f"{base_url}/api/me.php",
            {"Authorization": f"Bearer {guest_token}"},
        )
        assert status == 401, "guest token still valid after secret rotation"

        status, body = http_post(f"{base_url}/submit.php", {"flag": flag1})
        assert status == 200 and "Incorrect flag" in body, "stale flag was accepted"

        result2 = run_exploit(base_url)
        assert result2["flag"] == flag2, f"expected rotated flag {flag2}, got {result2['flag']}"

        status, body = http_post(f"{base_url}/submit.php", {"flag": flag2})
        assert status == 200 and "Correct flag" in body, "rotated flag was rejected"

        print(f"PASS  php-lab-jwt end-to-end  (flag1={flag1[:18]}...  flag2={flag2[:18]}...)")
        return 0
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()


if __name__ == "__main__":
    sys.exit(main())
