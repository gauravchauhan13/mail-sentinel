# Mail Sentinel with personal Gemini keys

## Run locally on Windows

Keep the Google Web client JSON in Downloads, with exactly one file matching `client_secret*.json`. Register `http://localhost:8000/api/v1/auth/google/callback` on that client. From the project root use PowerShell.

```powershell
.\backend\.venv\Scripts\python.exe backend\live_test.py personal
```

Open [Mail Sentinel](http://localhost:3000) and choose **Sign in with Google**. On first login, open Settings and paste a Gemini key into the masked field. **Verify and save** sends one synthetic classification request using Gemini 3.1 Flash-Lite. A failed check leaves the previous key in place. You can also continue without AI. Save a key later and use **Analyze all** for previously synced mail.

Each Google identity has one read-only mailbox. Saving a key enables automatic analysis on future syncs. Removing it stops new analysis requests. In-flight requests may finish. Sign-out keeps the key. To revoke a key completely, also revoke it in Google AI Studio.

Ctrl+C stops a foreground launcher. The personal launcher keeps the SQLite database and Windows DPAPI-protected storage key under `%LOCALAPPDATA%\MailSentinel`. Keep the same Windows profile and protect that directory. OAuth credentials and Gemini keys are encrypted. The database contains readable sanitized mail. The temporary `google-downloaded` launcher uses separate, disposable data and admin login.

## Deploy on an HTTPS host

Use a dedicated database and Redis instance for this mode. The app refuses to attach legacy admin mailboxes by matching email. Avoid switching a shared account database back to admin mode. Keep the API and frontend on the same site so browser cookies work. Use a reverse proxy, e.g. app.example.org to localhost port 3000 and api.example.org to localhost port 8000. Forward cookies and do not cache API responses or log callback query strings, authorization headers or request bodies.

Start from `.env.compose.example`. Supply production secrets using a private environment file or a secret manager. Set the following values, replacing the sample domain.

```dotenv
ENVIRONMENT=prod
MOCK_MODE=false
GOOGLE_SIGN_IN=true
GOOGLE_READ_ONLY=true
ENABLE_MAIL_WRITES=false
ENABLE_CALENDAR_WRITES=false
LLM_PROVIDER=gemini
GEMINI_API_KEY=
NEXT_PUBLIC_API_URL=https://api.example.org
FRONTEND_URL=https://app.example.org
GOOGLE_REDIRECT_URI=https://api.example.org/api/v1/auth/google/callback
ALLOWED_REDIRECT_ORIGINS='["https://app.example.org","https://api.example.org"]'
TOKEN_ACTIVE_KEY_VERSION=v1
```

- Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET for your Web client. Enable Gmail and Calendar APIs and register the exact production redirect URI. Use test users while the OAuth project is in testing.
- Set POSTGRES_PASSWORD to a strong, unique database password. Supply SESSION_SECRET with at least 32 random bytes encoded as text. Set TOKEN_ENCRYPTION_KEYS to `v1:` followed by an independent 32-byte random key in URL-safe Base64. Use the same secrets for the API and worker. Back up encryption keys separately from the database and retain old versions while ciphertext depends on them.
- Keep the PostgreSQL and Redis volumes across releases. Back up the database before running migrations. Build with the correct public API URL and run `docker compose up -d --build`. The API applies migrations at startup. Check /readyz and /api/v1/auth/method on the API. The latter should report google enabled.
- Test two distinct Google accounts, sign out and back in, then restart the API and worker and check the saved-key indicator again. Verify that sync and analysis use only the current mailbox.

## Before allowing public users

Google classifies Gmail read access as restricted. Review [scope verification and security assessment requirements](https://developers.google.com/workspace/gmail/api/auth/scopes) and [Workspace user data policies](https://developers.google.com/workspace/workspace-api-user-data-developer-policy). Address consent, retention, export, deletion and data protection before public release. Do not submit personal, sensitive or confidential mail to unpaid Gemini services. Review [Gemini terms](https://ai.google.dev/gemini-api/terms) and use synthetic mail during testing. Sanitization does not anonymize messages. The app cannot infer a key's billing status.
