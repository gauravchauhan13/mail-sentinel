"""Launch a private, loopback-only Mail Sentinel pilot on a Linux Docker host."""

import base64
import getpass
import json
import os
import re
import secrets
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENV = ROOT / ".env.private"
CALLBACK = "http://localhost:8000/api/v1/auth/google/callback"


def config(client_id: str, secret: str) -> dict[str, str]:
    if not re.fullmatch(r"[A-Za-z0-9_-]+\.apps\.googleusercontent\.com", client_id):
        raise SystemExit("Use a Google Web client ID.")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{10,256}", secret):
        raise SystemExit("Invalid Google client secret format.")
    return {
        "ENVIRONMENT": "dev",
        "MOCK_MODE": "false",
        "GOOGLE_SIGN_IN": "true",
        "GOOGLE_READ_ONLY": "true",
        "GOOGLE_CLIENT_ID": client_id,
        "GOOGLE_CLIENT_SECRET": secret,
        "GOOGLE_REDIRECT_URI": CALLBACK,
        "NEXT_PUBLIC_API_URL": "http://localhost:8000",
        "FRONTEND_URL": "http://localhost:3000",
        "ALLOWED_REDIRECT_ORIGINS": '["http://localhost:3000","http://localhost:8000"]',
        "POSTGRES_PASSWORD": secrets.token_hex(32),
        "SESSION_SECRET": secrets.token_urlsafe(48),
        "TOKEN_ENCRYPTION_KEYS": "v1:"
        + base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),
        "TOKEN_ACTIVE_KEY_VERSION": "v1",
        "ENABLE_MAIL_WRITES": "false",
        "ENABLE_CALENDAR_WRITES": "false",
        "LLM_PROVIDER": "gemini",
        "GEMINI_API_KEY": "",
    }


def main() -> None:
    os.chdir(ROOT)
    os.umask(0o077)
    if os.name != "posix":
        raise SystemExit("Run on the destination Linux server.")
    env = {
        k: os.environ[k]
        for k in ("HOME", "PATH", "USER", "XDG_RUNTIME_DIR")
        if k in os.environ
    }

    def run(*args: str) -> str:
        return subprocess.check_output(["docker", *args], env=env, text=True).strip()

    version = run("version", "--format", "{{.Server.Version}}")
    if int(version.split(".")[0]) < 28:
        raise SystemExit("Use Docker Engine 28 or newer for loopback port isolation.")
    run("compose", "version")
    if not ENV.exists():
        if not sys.stdin.isatty():
            raise SystemExit("Initialize in an interactive SSH session.")
        if run(
            "volume",
            "ls",
            "-q",
            "--filter",
            "label=com.docker.compose.project=mail-sentinel-private",
        ):
            raise SystemExit(
                "Existing volumes found. Restore your .env.private before continuing."
            )
        data = config(
            input("Google Web client ID: ").strip(),
            getpass.getpass("Client secret: ").strip(),
        )
        with ENV.open("x", encoding="utf8") as output:
            for key, value in data.items():
                output.write(f"{key}='{value}'\n")
    if ENV.is_symlink() or ENV.stat().st_mode & 0o077:
        raise SystemExit("Use a private regular .env.private file with mode 600.")
    args = [
        "compose",
        "-p",
        "mail-sentinel-private",
        "--env-file",
        str(ENV),
        "-f",
        "docker-compose.yml",
    ]
    services = json.loads(run(*args, "config", "--format", "json"))["services"]
    for name, service in services.items():
        if any(p.get("host_ip") != "127.0.0.1" for p in service.get("ports", [])):
            raise SystemExit("Refusing public port publishing.")
        if name.startswith("backend-"):
            values = service["environment"]
            if any(
                values.get(k) != v
                for k, v in {
                    "GOOGLE_SIGN_IN": "true",
                    "GOOGLE_READ_ONLY": "true",
                    "MOCK_MODE": "false",
                    "LLM_PROVIDER": "gemini",
                    "GOOGLE_REDIRECT_URI": CALLBACK,
                }.items()
            ):
                raise SystemExit("Unexpected private pilot settings.")
    subprocess.run(
        ["docker", *args, "up", "-d", "--build", "--wait", "--wait-timeout", "240"],
        env=env,
        check=True,
    )
    for _ in range(30):
        try:
            with urllib.request.urlopen("http://127.0.0.1:3000/", timeout=3) as page:
                assert page.status == 200
            with urllib.request.urlopen(
                "http://127.0.0.1:8000/api/v1/auth/method", timeout=3
            ) as api:
                if json.load(api).get("google") is True:
                    print("Private dashboard and Google sign-in endpoint ready.")
                    return
        except OSError:
            pass
        time.sleep(1)
    raise SystemExit("Dashboard or Google sign-in did not become ready.")


if __name__ == "__main__":
    main()
