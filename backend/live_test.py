"""Interactive, disposable local Google test and isolated Gemini 3.1 Flash-Lite dataset evaluation."""

import argparse
import base64
import getpass
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import nullcontext
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CALLBACK = "http://localhost:8000/api/v1/auth/google/callback"


def google_credentials(path: Path) -> tuple[str, str]:
    try:
        web = json.loads(path.read_text(encoding="utf-8-sig"))["web"]
        client_id = web["client_id"]
        secret = web["client_secret"]
        if not isinstance(client_id, str) or not client_id.endswith(".apps.googleusercontent.com"):
            raise ValueError
        if not isinstance(secret, str) or not secret.strip():
            raise ValueError
        if CALLBACK not in web.get("redirect_uris", []):
            raise SystemExit(f"Register {CALLBACK} in Google Cloud and download a new JSON file.")
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        raise SystemExit(
            "Select the JSON file for a Google Web application OAuth client."
        ) from None
    return client_id, secret


def google_env(database: Path, client_id: str, secret: str, password: str) -> dict[str, str]:
    url = "sqlite:///" + database.as_posix()
    return dict(
        os.environ,
        ENVIRONMENT="dev",
        MOCK_MODE="false",
        USE_FAKE_REDIS="true",
        DATABASE_URL=url,
        ALEMBIC_DATABASE_URL=url,
        GOOGLE_CLIENT_ID=client_id,
        GOOGLE_CLIENT_SECRET=secret,
        GOOGLE_REDIRECT_URI=CALLBACK,
        GOOGLE_READ_ONLY="true",
        GOOGLE_SIGN_IN="false",
        ENABLE_MAIL_WRITES="false",
        ENABLE_CALENDAR_WRITES="false",
        PAUSE_MAIL_WRITES="true",
        PAUSE_CALENDAR_WRITES="true",
        ADMIN_USERNAME="admin",
        ADMIN_PASSWORD=password,
        SESSION_SECRET=secrets.token_urlsafe(48),
        TOKEN_ACTIVE_KEY_VERSION="v1",
        TOKEN_ENCRYPTION_KEYS="v1:" + base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),
        ALLOWED_REDIRECT_ORIGINS='["http://localhost:3000","http://localhost:8000"]',
        FRONTEND_URL="http://localhost:3000",
        LLM_PROVIDER="mock",
        GEMINI_API_KEY="",
        LLM_API_KEY="",
        LLM_BASE_URL="",
        LLM_MODEL="",
        OPENAI_API_KEY="",
    )


def check_gemini(key: str) -> None:
    from datetime import UTC, datetime

    from app.core.errors import AppError, ProviderError
    from app.providers.llm_client import GEMINI_BASE, GEMINI_MODEL, OpenAICompatibleLLMProvider
    from app.providers.protocols import EmailAnalysisInput

    print("Checking Gemini 3.1 Flash-Lite with one synthetic message without accessing Gmail...")
    try:
        OpenAICompatibleLLMProvider(
            api_key=key, base_url=GEMINI_BASE, model=GEMINI_MODEL, timeout=90
        ).analyze_email(
            EmailAnalysisInput(
                email_id="check",
                sender="test@example.org",
                recipients=[],
                subject="News",
                sanitized_body="News",
                isolated_prompt_block="<untrusted_email_test>Monthly newsletter. No action required.</untrusted_email_test>",
                received_at=datetime.now(UTC),
            )
        )
    except ProviderError as exc:
        reason = (
            exc.message
            if exc.code == "llm_http_error"
            else "Check network connectivity and Gemini availability."
        )
        raise SystemExit(
            "Gemini check failed. " + reason + " No inbox data was processed."
        ) from None
    except (AppError, ValueError, TypeError):
        raise SystemExit(
            "Gemini check failed. No valid classification returned. No inbox data was processed."
        ) from None
    print("Gemini check passed.")


def local_encryption_key(folder: Path) -> str:
    """Keep a stable encryption key protected by this Windows user's DPAPI."""
    if os.name != "nt":
        raise SystemExit("Use Docker Compose for persistent Google sign-in outside Windows.")
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "storage.dpapi"
    if not path.exists() and (folder / "mail.db").exists():
        raise SystemExit("Restore storage.dpapi before opening the existing database.")
    script = """
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
$path = $env:MAIL_KEY_PATH
$scope = [Security.Cryptography.DataProtectionScope]::CurrentUser
if (-not [IO.File]::Exists($path)) {
    $bytes = New-Object byte[] 32
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $encrypted = [Security.Cryptography.ProtectedData]::Protect($bytes,$null,$scope)
    $stream = [IO.File]::Open($path,[IO.FileMode]::CreateNew)
    try { $stream.Write($encrypted,0,$encrypted.Length) } finally { $stream.Dispose() }
}
$data = [Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($path),$null,$scope)
[Convert]::ToBase64String($data)
"""
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
        env=dict(os.environ, MAIL_KEY_PATH=str(path)),
        capture_output=True,
        check=False,
    )
    if result.returncode:
        raise SystemExit("Could not open Windows protected storage. Use the same Windows profile.")
    value = base64.b64decode(result.stdout.strip(), validate=True)
    if len(value) != 32:
        raise SystemExit("Invalid local storage key")
    return "v1:" + base64.urlsafe_b64encode(value).decode()


def google(*, downloaded: bool = False, persistent: bool = False) -> int:
    if downloaded:
        files = list((Path.home() / "Downloads").glob("client_secret*.json"))
        if len(files) != 1:
            raise SystemExit(
                "Expected one Google client JSON in Downloads. Use google mode to choose a file."
            )
        path = files[0]
    else:
        raw = input("Path to Google Web client JSON (drag it here): ")
        path = Path(raw.strip().strip('"').strip("'")).expanduser()
    client_id, secret = google_credentials(path)
    password = (
        secrets.token_urlsafe(32)
        if persistent
        else getpass.getpass("Choose a temporary admin password (16+ characters): ")
    )
    if len(password.strip()) < 16 or password == "admin-dev-password":
        raise SystemExit("Choose a unique password of at least 16 characters.")
    for port in (3000, 8000):
        with socket.socket() as probe:
            try:
                probe.bind(("127.0.0.1", port))
            except OSError:
                raise SystemExit(
                    f"Port {port} is busy. Stop the existing local server first."
                ) from None
    frontend = ROOT.parent / "frontend"
    normal = frontend / ".next/BUILD_ID"
    staged = frontend / ".next-staged/BUILD_ID"
    use_staged = staged.exists() and (
        not normal.exists() or staged.stat().st_mtime > normal.stat().st_mtime
    )
    if not use_staged and not normal.exists():
        raise SystemExit(
            "Run npm run build in frontend with NEXT_PUBLIC_API_URL=http://localhost:8000."
        )
    directory = Path(os.getenv("LOCALAPPDATA", str(Path.home()))) / "MailSentinel"
    with (
        nullcontext(str(directory))
        if persistent
        else tempfile.TemporaryDirectory(prefix="mail-readonly-")
    ) as tmp:
        env = google_env(Path(tmp) / "mail.db", client_id, secret, password)
        if persistent:
            env.update(
                GOOGLE_SIGN_IN="true",
                LLM_PROVIDER="gemini",
                TOKEN_ENCRYPTION_KEYS=local_encryption_key(directory),
            )
        else:
            print(
                "Gemini 3.1 Flash-Lite auto-analysis sends sanitized message text and email metadata to Google for all synced mail. Google may use free-tier content to improve its products. Use a test inbox. API charges may apply."
            )
        if not persistent and (
            input(
                "Enable Gemini 3.1 Flash-Lite for one synthetic check and this inbox? Type YES to allow or press Enter for local rules: "
            ).strip()
            == "YES"
        ):
            key = gemini_key()
            if not key:
                raise SystemExit("No Gemini API key entered. No messages were processed.")
            check_gemini(key)
            env.update(LLM_PROVIDER="gemini", GEMINI_API_KEY=key)
        subprocess.run(
            [sys.executable, "-m", "alembic", "upgrade", "head"], cwd=ROOT, env=env, check=True
        )
        processes: list[subprocess.Popen[bytes]] = []
        try:
            processes.append(
                subprocess.Popen(
                    [
                        sys.executable,
                        "-m",
                        "uvicorn",
                        "app.main:app",
                        "--host",
                        "127.0.0.1",
                        "--port",
                        "8000",
                        "--no-access-log",
                    ],
                    cwd=ROOT,
                    env=env,
                )
            )
            processes.append(
                subprocess.Popen(
                    [
                        "node",
                        "node_modules/next/dist/bin/next",
                        "start",
                        "-H",
                        "127.0.0.1",
                        "-p",
                        "3000",
                    ],
                    cwd=frontend,
                    env=dict(
                        os.environ,
                        MAIL_STAGED_BUILD="1" if use_staged else "0",
                        NEXT_TELEMETRY_DISABLED="1",
                        GEMINI_API_KEY="",
                        GOOGLE_API_KEY="",
                        LLM_API_KEY="",
                        OPENAI_API_KEY="",
                    ),
                )
            )
            if persistent:
                print(
                    "Open http://localhost:3000 and sign in with Google. Settings and synced mail persist on this PC."
                )
            else:
                print(
                    "After startup open http://localhost:3000 and sign in as admin. Choose Settings > Start Google OAuth."
                )
            if not persistent:
                print(
                    "Read-only session. Ctrl+C stops both servers and removes the temporary test database."
                )
            while all(p.poll() is None for p in processes):
                time.sleep(0.5)
            return 1
        finally:
            for p in processes:
                if p.poll() is None:
                    p.terminate()
                try:
                    p.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()


def gemini_key() -> str:
    return (
        os.getenv("GEMINI_API_KEY", "").strip()
        or getpass.getpass("Gemini API key (hidden): ").strip()
    )


def evaluate() -> int:
    print(
        "This sends the project evaluation dataset to Gemini 3.1 Flash-Lite and may incur API charges."
    )
    key = gemini_key()
    if not key:
        return 0
    env = dict(
        os.environ,
        MOCK_MODE="false",
        ENVIRONMENT="dev",
        LLM_PROVIDER="gemini",
        GEMINI_API_KEY=key,
        LLM_API_KEY="",
        OPENAI_API_KEY="",
        GOOGLE_CLIENT_ID="",
        GOOGLE_CLIENT_SECRET="",
        DATABASE_URL="sqlite:///:memory:",
        USE_FAKE_REDIS="true",
        ENABLE_MAIL_WRITES="false",
        ENABLE_CALENDAR_WRITES="false",
    )
    return subprocess.call(
        [sys.executable, "-m", "evals.run_evals", "--mode", "live", "--fail-on-threshold"],
        cwd=ROOT,
        env=env,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "mode", choices=["personal", "google", "google-downloaded", "gemini", "check-gemini"]
    )
    mode = parser.parse_args().mode
    if mode != "personal" and not sys.stdin.isatty():
        raise SystemExit("Use an interactive terminal for hidden password input.")
    try:
        if mode == "personal":
            sys.exit(google(downloaded=True, persistent=True))
        if mode == "check-gemini":
            print(
                "One synthetic Gemini 3.1 Flash-Lite request. API charges may apply. No Gmail access."
            )
            key = getpass.getpass("Gemini API key (hidden, Enter to cancel): ").strip()
            if key:
                check_gemini(key)
            sys.exit(0)
        sys.exit(evaluate() if mode == "gemini" else google(downloaded=mode == "google-downloaded"))
    except KeyboardInterrupt:
        print("Stopped.")
