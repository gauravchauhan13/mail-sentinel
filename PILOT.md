# Private pilot runbook

This release assumes one trusted administrator with access to every connected account. Keep it on a private network. Do not expose it as a shared service.

## Before upgrading

1. Stop new approvals, let active jobs finish and reconcile any outstanding sends and events against the provider. Back up PostgreSQL and separately preserve all encryption key versions. Keep the prior application image and configuration.
2. The new approval digest includes the Google account, action type and payload. Pending and approved records created by earlier builds fail verification. Reject old pending proposals and recreate outstanding actions under new idempotency keys only after confirming they were never delivered. Never rewrite old checksums to bypass review.
3. Stop old workers before starting this version. Every processor needs the same PostgreSQL locking protocol and write settings. Do not mix old and new processes.
4. Native backend commands load `backend/.env` when run from `backend`. Compose reads the root `.env`. Use a fresh database and Redis service for staging. Never use test fixtures against pilot data. The opt-in external tests truncate SQL tables and flush the selected Redis database.

## Configure staging

- Start with [.env.compose.example](.env.compose.example). Keep secrets out of source control. Set a fresh URL-safe database password before initializing the PostgreSQL volume. Existing volumes require a coordinated database password change. Supply `COMPOSE_DATABASE_URL` explicitly for an external database or credentials that require URL encoding.
- Set `ENVIRONMENT=prod`, `MOCK_MODE=false`, a non-default administrator password of at least 16 characters, a random session secret of at least 32 characters and the versioned token key ring described in [README](README.md). Keep the default Redis and PostgreSQL services private.
- Terminate HTTPS at a trusted reverse proxy on the host. Set `FRONTEND_URL` and build-time `NEXT_PUBLIC_API_URL` to their HTTPS origins. Use same-site hosts for the session cookie. List both exact origins in `ALLOWED_REDIRECT_ORIGINS`. Register the API origin followed by `/api/v1/auth/google/callback` as `GOOGLE_REDIRECT_URI`. Configure a dedicated Google test client and mailbox. Exclude callback query strings from proxy logs. Ensure the proxy passes a reliable client address for login throttling.
- Keep both `ENABLE_MAIL_WRITES` and `ENABLE_CALENDAR_WRITES` false. Mail writes include draft creation. These are application controls. Review the OAuth scopes before consenting. Keep `LLM_PROVIDER=mock` to disable production analysis until external processing is approved.
- Validate with `docker compose config -q` and `docker compose run --rm --no-deps backend-api python -m app.core.preflight`. Build and start with `docker compose up --build --wait` only on the intended host. Check `/healthz` and `/readyz`. Connect only the test account and verify read-only sync. Initial import and expired-cursor recovery fetch the latest 25 messages. Incremental sync follows all history pages. This is not a complete mailbox archive.

## Observe and stop

An authenticated request to `GET /api/v1/jobs/operations` returns aggregate job states, oldest pending timestamp, Redis queue depth, worker last poll, reconnect count, uncertain deliveries and feature flags. A missing poll after five minutes without a worker loop iteration may indicate a long-running job or a stopped worker. Check the job state before restarting. Configure external alerts for readiness failures, growing queue age, missed polls and any uncertain delivery. Verify alert routing with a test incident.

For an emergency stop, block inbound traffic and stop the API and worker. An in-flight provider request may already have succeeded. Set `PAUSE_MAIL_WRITES=true` or `PAUSE_CALENDAR_WRITES=true` and recreate **both** services before bringing them back. A restart alone does not reload environment changes. A paused queued job may reach the dead-letter queue. Review provider history and the audit record before any replay. Never replay an uncertain delivery. Reconnect accounts marked `reconnect_required` through Settings.

## Backups and rollback

Use a scheduled encrypted backup destination with restricted access. For the bundled PostgreSQL container, run [the backup script](scripts/backup-postgres.sh) with `sh scripts/backup-postgres.sh` from the project root on a Linux host with `BACKUP_DIR` pointing at that mounted destination. Schedule and retention are operator decisions. A backup contains mailbox data. Do not upload it to CI or store it alongside the key ring.

Restore into a new isolated database with provider traffic blocked. Check record counts, token decryption, pending work and audit history. CI exercises this with synthetic data. Record recovery time and the last recovered timestamp. To roll back, stop both processes, verify schema and approval compatibility with the previous image, and keep all outbound access blocked until reconciliation finishes. Do not automatically downgrade a live database or restore a stale Redis queue.

Release requires the [remaining staging checks](PRODUCTION_READINESS.md), including a monitored pilot. The browser script uses development credentials and is only for a disposable mock stack on localhost.
