# Mail Sentinel

A human-in-the-loop email assistant built with FastAPI, Next.js and the Model Context Protocol (MCP). It turns incoming mail into tasks, suggested replies and meeting proposals. The person reading the inbox decides what happens next.

**Example** A colleague asks for a meeting next week. Mail Sentinel identifies the request, checks calendar availability and helps draft a reply. You can edit the draft, copy it or place it in Approvals. In read-only Google mode, even an approved proposal cannot send mail or create a calendar event.

## Try it with synthetic mail

With Docker Compose installed, start the local demo from the repository root. No Google credentials or Gemini key are needed. Use a fresh checkout with the default mock settings.

```sh
docker compose up --build -d
docker compose ps
```

1. Open [localhost:3000](http://localhost:3000) and sign in with the local demo credentials `admin` / `admin-dev-password`.
2. Connect a mock account and select **Sync Now**. Check the progress bar. **Analyze all** handles outstanding mail and retries failures.
3. Open the coffee invitation, select **Draft reply**, edit the text and save to **Approvals**.
4. Compare that message with the simulated suspicious email. Inspect **Audit & Jobs** for the recorded decisions.

Use `docker compose down` to stop the containers. Database volumes persist. Keep the mock credentials on loopback only.

## How it works

| Component | Responsibility |
| --- | --- |
| [Next.js and TypeScript](frontend/src) | Inbox, search, task list, review queue, calendar and personal settings |
| [FastAPI](backend/app/api/v1) | Google OAuth with PKCE, signed sessions, CSRF checks and mailbox-scoped access |
| [Worker](backend/app/worker) | Redis jobs for ingestion and analysis, duplicate prevention, retries and dead-letter handling |
| [Analysis](backend/app/services/analyzer.py) | Sanitize untrusted mail, screen for prompt injection, validate structured results and extract tasks |
| [MCP server](MCP.md) | Eight account-bound tools for reading, triage and proposals over stdio |
| [Storage](backend/alembic) | PostgreSQL in Compose or SQLite locally, with versioned migrations |

The dashboard uses the REST API. The optional MCP server is a separate local process. A proposal can enter the review queue through either interface. MCP clients cannot approve or execute it.

## Run without Docker

Use Python 3.12 and Node.js 22. From a clean checkout, copy `.env.example` to `backend/.env`. In one terminal run the following commands.

```sh
cd backend
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
python -m alembic upgrade head
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

In PowerShell replace the activation command with `.\.venv\Scripts\Activate.ps1`. Start the dashboard in a second terminal from the repository root.

```sh
cd frontend
npm ci
npm run dev
```

The native mock setup uses SQLite and in-process fake Redis. For a separate worker use a real Redis instance, set `USE_FAKE_REDIS=false` for both processes and run `python -m app.worker.runner` in the backend environment.

## Google sign-in and personal keys

Follow [Google login setup](GOOGLE_LOGIN.md) for the persistent Windows launcher or server configuration. Sign in with Google and save a personal Gemini 3.1 Flash-Lite key in Settings. A synthetic check runs before replacement. Users can remove their key and keep using the inbox. Automatic analysis sends sanitized text and metadata to Google and may incur charges.

OAuth tokens and personal keys use account-bound AES-256-GCM encryption. Synced mail is readable in the database. Protect the database and its backups. Sanitization does not anonymize mail. Use synthetic data with unpaid AI services. The local mock classifier runs without an external AI provider.

## Verification

The latest local run passed **86 backend tests** with **87% backend statement coverage** and **9 frontend tests**. The suite includes mocked two-user isolation, key replacement, approval transitions and failure recovery. Chrome smoke checks used synthetic mail. These results measure software behavior, not model accuracy.

```sh
# In backend with the environment activated
python -m pytest --cov=app
python -m ruff check
python -m mypy app evals tests
python -m evals.run_evals --dataset evals/golden_dataset.jsonl --mode mock --fail-on-threshold

# In frontend
npm run lint
npm run typecheck
npm test
npm run build
```

See [CI workflow template](.github/ci.yml.example), [MCP tool reference](MCP.md), [pilot operations](PILOT.md) and [release checklist](PRODUCTION_READINESS.md). A public deployment, Google verification and real-world accuracy measurements remain open.

To enable GitHub Actions, move the template to  .github/workflows/ci.yml in a commit with workflow permissions.
