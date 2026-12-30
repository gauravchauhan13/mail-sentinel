"use client";

import { PersonalKey } from "../../components/PersonalKey";
import { useState } from "react";
import { useAppSession } from "../../components/AppShell";
import {
  deleteAccount,
  mockConnectAccount,
  startGoogleOAuth,
} from "../../lib/api";
import {
  formatDateTime,
  formatLabel,
  getErrorMessage,
  isMockAccount,
} from "../../lib/format";
import type { GoogleOAuthStartResponse } from "../../lib/types";

function isSafeHttpUrl(raw: string): boolean {
  try {
    const parsed = new URL(raw);
    return parsed.protocol === "https:" || parsed.protocol === "http:";
  } catch {
    return false;
  }
}

export default function SettingsPage() {
  const { session, accounts, mockMode, refreshAccounts, setMockMode } =
    useAppSession();
  const [connectingMock, setConnectingMock] = useState(false);
  const [startingOAuth, setStartingOAuth] = useState(false);
  const [disconnectingId, setDisconnectingId] = useState<string | null>(null);
  const [oauthStart, setOauthStart] = useState<GoogleOAuthStartResponse | null>(
    null,
  );
  const [feedback, setFeedback] = useState<{
    kind: "success" | "danger" | "info";
    text: string;
  } | null>(null);

  async function handleMockConnect() {
    setConnectingMock(true);
    setFeedback(null);
    try {
      const account = await mockConnectAccount();
      setMockMode(true);
      await refreshAccounts();
      setFeedback({
        kind: "success",
        text: `Connected mock account ${account.email_address}.`,
      });
    } catch (err) {
      setFeedback({ kind: "danger", text: getErrorMessage(err) });
    } finally {
      setConnectingMock(false);
    }
  }

  async function handleStartGoogleOAuth() {
    setStartingOAuth(true);
    setFeedback(null);
    try {
      const response = await startGoogleOAuth();
      setMockMode(response.mock_mode);
      setOauthStart(null);
      if (!isSafeHttpUrl(response.authorization_url)) {
        setFeedback({
          kind: "danger",
          text: "Blocked unsafe authorization URL scheme returned by server.",
        });
        return;
      }
      setOauthStart(response);
      setFeedback({
        kind: "info",
        text: response.mock_mode
          ? "Mock mode is active. Use the generated PKCE authorization link below or click Mock Connect Account."
          : "Google OAuth PKCE flow initialized. Continue via the authorization link below.",
      });
    } catch (err) {
      setFeedback({ kind: "danger", text: getErrorMessage(err) });
    } finally {
      setStartingOAuth(false);
    }
  }

  async function handleDisconnect(accountId: string, emailAddress: string) {
    setDisconnectingId(accountId);
    setFeedback(null);
    try {
      await deleteAccount(accountId);
      await refreshAccounts();
      setFeedback({
        kind: "success",
        text: `Disconnected ${emailAddress} and recorded audit event.`,
      });
    } catch (err) {
      setFeedback({ kind: "danger", text: getErrorMessage(err) });
    } finally {
      setDisconnectingId(null);
    }
  }

  return (
    <div className="stack">
      <div className="page-header">
        <div>
          <h1 className="page-title">Settings & Connections</h1>
          <p className="page-description">
            Manage OAuth mailbox connections and review enforced security and
            approval policies.
          </p>
        </div>

        <div className="row">
          <span
            className={`badge ${mockMode ? "badge-warning" : "badge-success"}`}
          >
            {mockMode ? "Demo mode" : "Google mode"}
          </span>
        </div>
      </div>

      {feedback ? (
        <div
          className={`banner banner-${feedback.kind}`}
          role={feedback.kind === "danger" ? "alert" : "status"}
        >
          {feedback.text}
        </div>
      ) : null}

      {session.role === "google" ? (
        <PersonalKey address={accounts[0]?.email_address ?? session.username} />
      ) : (
        <section className="card stack">
          <div className="row-between">
            <div>
              <h2 className="section-title" style={{ marginBottom: 4 }}>
                Account Connections
              </h2>
              <p className="muted small" style={{ margin: 0 }}>
                OAuth access and refresh tokens are encrypted at rest with
                per-account AEAD AAD and never exposed to the browser.
              </p>
            </div>
            <div className="row">
              {mockMode && (
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => {
                    void handleMockConnect();
                  }}
                  disabled={connectingMock}
                >
                  {connectingMock ? "Connecting…" : "Mock Connect Account"}
                </button>
              )}
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => {
                  void handleStartGoogleOAuth();
                }}
                disabled={startingOAuth}
              >
                {startingOAuth ? "Initializing…" : "Start Google OAuth"}
              </button>
            </div>
          </div>

          {oauthStart && isSafeHttpUrl(oauthStart.authorization_url) ? (
            <div className="banner banner-info stack-sm">
              <div className="banner-title">OAuth PKCE Session Ready</div>
              <div className="small mono">
                state: {oauthStart.state.slice(0, 16)}…
              </div>
              <div>
                <a
                  href={oauthStart.authorization_url}
                  rel="noopener noreferrer"
                  className="btn btn-primary btn-sm"
                >
                  Continue to Authorization Provider
                </a>
              </div>
            </div>
          ) : null}

          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Account</th>
                  <th>Provider</th>
                  <th>Status</th>
                  <th>Key Version</th>
                  <th>Last Synced</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {accounts.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="empty-state">
                      No connected accounts yet.
                    </td>
                  </tr>
                ) : (
                  accounts.map((account) => (
                    <tr key={account.id}>
                      <td>
                        <div style={{ fontWeight: 600 }}>
                          {account.email_address}
                        </div>
                        <div className="row" style={{ marginTop: 4 }}>
                          {isMockAccount(account) ? (
                            <span className="badge badge-warning">mock</span>
                          ) : null}
                          <span className="small muted">
                            {account.scopes.length} scope(s)
                          </span>
                        </div>
                      </td>
                      <td>{formatLabel(account.provider)}</td>
                      <td>
                        <span className="badge badge-info">
                          {account.sync_status === "reconnect_required"
                            ? "Reconnect using Start Google OAuth"
                            : formatLabel(account.sync_status)}
                        </span>
                      </td>
                      <td className="mono">{account.key_version}</td>
                      <td>{formatDateTime(account.last_synced_at)}</td>
                      <td>
                        <button
                          type="button"
                          className="btn btn-danger btn-sm"
                          onClick={() => {
                            void handleDisconnect(
                              account.id,
                              account.email_address,
                            );
                          }}
                          disabled={disconnectingId === account.id}
                        >
                          {disconnectingId === account.id
                            ? "Removing…"
                            : "Disconnect"}
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}

      <section className="card stack-sm">
        <h2 className="section-title">Security & Approval Policy</h2>
        <div className="grid-2">
          <div className="banner banner-info">
            <div className="banner-title">Session & CSRF Enforcement</div>
            <div>
              Sessions use signed <code className="mono">HttpOnly</code> cookies
              with <code className="mono">SameSite=Lax</code>. Mutating requests
              automatically send an in-memory{" "}
              <code className="mono">X-CSRF-Token</code> header.
            </div>
          </div>

          <div className="banner banner-warning">
            <div className="banner-title">Human-in-the-Loop Execution Gate</div>
            <div>
              All outbound emails, drafts, and calendar invites enter the
              approval queue in <code className="mono">pending</code> state with
              a SHA-256 checksum verified before approval and execution.
            </div>
          </div>

          <div className="banner banner-danger">
            <div className="banner-title">Prompt-Injection Isolation</div>
            <div>
              Untrusted email content is sanitized, rendered exclusively as
              plain JSX text nodes, and blocked from one-click AI reply drafting
              when injection signals are detected.
            </div>
          </div>

          <div className="banner banner-success">
            <div className="banner-title">Append-Only Audit Trail</div>
            <div>
              Logins, account connections, sanitization telemetry,
              prompt-injection blocks, approvals, executions, and DLQ replays
              are persisted immutably in{" "}
              <code className="mono">audit_logs</code>.
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}
