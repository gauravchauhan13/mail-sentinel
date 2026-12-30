import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient

import live_test
from app.core.config import Settings, clear_settings_cache, get_settings
from app.main import create_app
from app.providers.google_oauth import READ_ONLY_SCOPES


def test_live_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, isolated_env: Path) -> None:
    path = tmp_path / "web.json"
    web = {"client_id": "test.apps.googleusercontent.com", "client_secret": "dummy"}
    path.write_text(json.dumps({"web": web}))
    with pytest.raises(SystemExit, match="Register"):
        live_test.google_credentials(path)
    path.write_text(json.dumps({"web": {**web, "redirect_uris": [live_test.CALLBACK]}}))
    cid, secret = live_test.google_credentials(path)
    password = "only-a-fixture-password"
    env = live_test.google_env(isolated_env, cid, secret, password)
    env["DATABASE_URL"] = get_settings().database_url
    for name in Settings.model_fields:
        if name.upper() in env:
            monkeypatch.setenv(name.upper(), env[name.upper()])
    clear_settings_cache()
    settings = get_settings()
    assert settings.google_read_only and not settings.mock_mode
    assert not settings.writes_allowed("send_email")
    assert not settings.writes_allowed("create_calendar_event")
    assert settings.llm_provider == "mock" and not settings.llm_api_key
    with TestClient(create_app()) as client:
        login = client.post("/api/v1/auth/login", json={"username": "admin", "password": password})
        assert login.status_code == 200
        url = client.get("/api/v1/auth/google/start").json()["authorization_url"]
        params = parse_qs(urlsplit(url).query)
        assert set(params["scope"][0].split()) == set(READ_ONLY_SCOPES)
        assert params["include_granted_scopes"] == ["false"]
        assert params["redirect_uri"] == [live_test.CALLBACK]


def test_evaluation_is_separate(monkeypatch: pytest.MonkeyPatch) -> None:
    from unittest.mock import Mock

    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    run = Mock(return_value=0)
    monkeypatch.setattr(live_test.subprocess, "call", run)
    monkeypatch.setattr(live_test.getpass, "getpass", lambda _: "fixture-key")
    assert live_test.evaluate() == 0
    env = run.call_args.kwargs["env"]
    assert "fixture-key" not in run.call_args.args[0]
    assert env["GEMINI_API_KEY"] == "fixture-key"
    assert env["LLM_PROVIDER"] == "gemini"
    assert not env["LLM_API_KEY"]
    assert not env["GOOGLE_CLIENT_SECRET"]
    assert env["DATABASE_URL"] == "sqlite:///:memory:"
