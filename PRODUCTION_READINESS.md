# Production readiness plan for the email assistant

**Release decision — hold production.** Target a private, single-admin deployment first. A public service with independent users has additional requirements in phase 5. A private pilot does not authorize public signups.

The initial local run passed 54 backend tests with 85% coverage, six frontend tests, lint, type checks, the Next.js build, SQLite migration rollback and reapplication, and 30 mock evaluation cases. Gmail client coverage was 36%. Live Google and AI calls, browser workflows, Docker, PostgreSQL and real Redis remain unverified.

## Implementation update

The [pilot runbook](PILOT.md) describes the new settings and upgrade requirements. Checkboxes below represent release evidence. Work implemented without the required staging evidence remains open.

| Area | Current evidence |
| --- | --- |
| Local verification | 71 backend tests passed with 86% overall coverage and 76% Gmail client coverage. Six frontend tests, lint, typing, build, SQLite migration round trip and 30 mock evaluations passed. |
| Browser | Headless Chrome passed login, mock connection, sync, 40 inbox reads at concurrency four, logout and the unauthenticated access check. Local p95 for reads was 58 ms. |
| Configuration and provider logic | Startup validation, login throttling, logout revocation, refresh and reconnect handling, paginated history, approval integrity and write switches implemented. |
| Recovery | Simulated abandoned work and interrupted delivery tested. PostgreSQL locking, real Redis delivery, restart and synthetic database restore require a successful CI run. |
| Live and public release | No live Google, model, pilot, public identity or Google review evidence. Public release remains blocked. |

## Release sequence

| Phase | Suggested owner | Exit evidence |
| --- | --- | --- |
| 1. Deployment defaults | Backend and operations | Invalid production settings fail startup and staging boots |
| 2. Account and job lifecycle | Backend | Expiry, revocation, crash and duplicate tests pass |
| 3. Controlled integration | QA and backend | Redacted browser and provider test results |
| 4. Private pilot | Operations and product | Restore drill, rollback drill and monitored pilot pass |
| 5. Public release | Product and security | Access isolation, privacy and Google review complete |

Start the Google scope and data-use review immediately if a public release is planned. Phases 1 and 2 can proceed without live credentials. Use synthetic data until both pass.

## 1. Make production configuration safe

- [ ] In [config.py](backend/app/core/config.py), reject default or empty admin credentials, mock mode, fake Redis, SQLite, malformed encryption keys, missing active key and insecure public origins in production. Validate both API and worker startup. Add one failing configuration test for each condition and one successful production profile with dummy secrets.
- [ ] Separate local and Compose environment examples. Document the working directory for loading environment variables. Ensure the API and worker use the same PostgreSQL and Redis services. Check the frontend's build-time API URL and the exact OAuth callback URL. Keep secrets out of the frontend, build output and logs.
- [ ] Run the PostgreSQL and Redis job in [CI](.github/workflows/ci.yml) against disposable services. Build the Compose stack from scratch, run migrations, verify /healthz and /readyz, enqueue a synthetic job through the API and observe the worker finish it. Repeat after restarting services. Never point the test suite at shared data because its external fixtures truncate tables and flush Redis.
- [ ] Test login throttling, logout, cookie settings, CSRF rejection and denied access to protected routes. Check logs using synthetic markers for tokens and email bodies. Block release if any marker appears in logs.

## 2. Keep Google connections and approved actions reliable

- [ ] Connect the existing [OAuth refresh method](backend/app/providers/google_oauth.py) to a shared token service used by [sync](backend/app/services/ingestion.py), [execution](backend/app/services/executor.py), [calendar](backend/app/api/v1/calendar.py) and any live MCP access. Refresh before expiry, serialize concurrent refreshes per account, preserve an existing refresh token when Google omits it, and persist encrypted replacements and expiry together.
- [ ] Simulate an expired token, simultaneous API and worker calls, revoked consent, rate limits and provider downtime. Require one refresh for concurrent callers, bounded retries for transient failures and a visible reconnect state for revoked access. Follow [Google's OAuth web application flow](https://developers.google.com/identity/protocols/oauth2/web-server).
- [ ] Exercise [Gmail client](backend/app/providers/gmail_client.py) pagination, repeated sync, stale history recovery, HTML and multipart mail, draft creation and send errors with recorded synthetic responses. Compare expected provider message IDs with stored IDs after every retry. Require zero missing or duplicate messages in the fixture.
- [ ] Test [queue](backend/app/worker/queue.py) recovery by stopping the worker after dequeue, during a provider call and after provider success before database commit. Recover abandoned jobs using durable state. Route uncertain sends and event creation to manual reconciliation before retrying. A repeated approval or worker restart must never cause a second delivery.
- [ ] Bind approval to the exact account, recipients, content and event details. Verify rejection, edits after approval, double clicks and concurrent workers. Changed content requires fresh approval. Verify MCP cannot bypass approval. Add independent switches to pause email sends and calendar writes, including queued work.

## 3. Test with a dedicated Google account

Use a separate Google Cloud project, Gmail and Calendar APIs, an OAuth web client and a registered staging callback. Store credentials in the staging secret store. Use synthetic messages and controlled recipients only. Start with outbound actions disabled.

| Scenario | Pass condition |
| --- | --- |
| Browser login, Google consent, sync and reconnect | Correct mailbox appears, repeated sync is stable, revocation stops access and reconnect resumes it |
| Token expiry during background work | Sync continues unattended after expiry and restart |
| Reply proposal and rejection | No message reaches a recipient and the audit trail records rejection |
| Explicitly authorized test send | Exactly one message reaches the designated test inbox with the approved content |
| Calendar approval | One event in the test calendar with correct time zone, no conflicting booking and no unintended invitations |
| Provider outage | Dashboard shows recoverable status, alerts fire and no uncertain write is automatically repeated |

Automate the browser flow with mocked providers in CI. Keep live writes in a separate, explicitly authorized staging run. Record run IDs and redacted results.

**AI release condition.** Review what leaves the system before enabling an external model. Use a labeled holdout set of synthetic or approved redacted mail, including ambiguous due dates, quoted threads and misleading instructions. Run the intended model and record its version, cost and latency. Apply the existing evaluation thresholds of at least 90% classification accuracy, 0.85 action F1, 95% injection blocking, at most 5% false positives and 100% valid slots. Require zero unapproved actions. Keep AI features disabled if the model fails.

## 4. Operate and roll back a private pilot

- [ ] Monitor API errors and latency, worker heartbeat, oldest pending job, sync freshness, OAuth failures, model spend, and uncertain deliveries. Assign an operator and trigger a test alert. Keep sensitive mail content out of telemetry.
- [ ] Back up PostgreSQL and protect versioned encryption keys separately. Restore into an isolated environment with external writes blocked. Verify test token decryption, approvals, audit entries and job reconciliation. Record elapsed recovery time and data loss against agreed limits.
- [ ] Rehearse deploying the prior application image against the migrated schema. Document compatibility and recovery steps before each migration. Do not blindly reverse a live migration or replay outbound jobs.
- [ ] Run at twice the expected pilot load using synthetic data. Verify the backlog drains, no jobs disappear and response times meet the agreed service target. Record the actual load and timings.
- [ ] Proposed pilot window — 48 hours with one controlled mailbox. Start with sync only, then enable approved actions individually after phase 3 passes. Require zero unexplained sync gaps, unauthorized actions, duplicates or unresolved deliveries.

**Stop conditions.** On unexpected access, duplicate delivery, missing jobs or leaked data, pause affected operations immediately. Stop workers if necessary, preserve audit records, revoke affected access when warranted, restore the last compatible build and reconcile provider history before resuming. Re-run the failed scenario before reopening.

## 5. Public release requirements

- [ ] For independent users, replace the shared admin access model with individual identities and ownership checks across API, database queries, jobs, audit views and MCP. Test two unrelated users and require complete isolation of messages, actions and credentials.
- [ ] Minimize requested Google scopes. Document how mail flows through storage, model providers and backups. Publish consent, retention, deletion and disconnect procedures. Verify deletion and revocation with a test account.
- [ ] Determine applicable verification and security assessment requirements for the chosen audience and server-side data handling. Complete applicable reviews before launch. See [Gmail scope classifications](https://developers.google.com/workspace/gmail/api/auth/scopes) and [Google Workspace user data policy](https://developers.google.com/workspace/workspace-api-user-data-developer-policy).
- [ ] Record the release version, CI run, staging evidence, restore and rollback results, incident contact and approval decision. Expand access gradually. Any unresolved issue involving mailbox isolation, credentials, data loss or unintended delivery blocks release.
