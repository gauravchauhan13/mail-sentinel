"use client";

import { Mail } from "lucide-react";
import { useState, useEffect } from "react";
import type { FormEvent } from "react";
import { login, apiFetch, API_BASE_URL } from "../lib/api";
import { getErrorMessage } from "../lib/format";
import type { UserSession } from "../lib/types";

interface LoginFormProps {
  onSuccess: (session: UserSession) => void;
}

export function LoginForm({ onSuccess }: LoginFormProps) {
  const [google, setGoogle] = useState<boolean | null>(null);
  useEffect(() => {
    let active = true;
    apiFetch<{ google: boolean }>("/api/v1/auth/method", { cache: "no-store" })
      .then((data) => {
        if (active) setGoogle(data.google);
      })
      .catch(() => {
        if (active)
          setError("Cannot reach Mail Sentinel. Check the server and retry.");
      });
    return () => {
      active = false;
    };
  }, []);
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const session = await login(username.trim(), password);
      onSuccess(session);
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="login-page">
      <div className="login-card">
        <div className="login-header">
          <div className="brand-mark" aria-hidden="true">
            <Mail size={26} />
          </div>
          <div>
            <h1 className="login-title">Mail Sentinel</h1>
          </div>
        </div>
        <p className="login-subtitle">
          {google === null
            ? error
              ? ""
              : "Checking sign-in options..."
            : google
              ? "Connect your inbox to review important mail, plan meetings and draft replies."
              : "Sign in to review mail, tasks and pending approvals."}
        </p>

        {error ? (
          <div
            className="banner banner-danger"
            role="alert"
            style={{ marginBottom: 16 }}
          >
            {error}
          </div>
        ) : null}

        {google === null ? (
          error && (
            <button
              className="btn btn-secondary"
              onClick={() => window.location.reload()}
            >
              Retry
            </button>
          )
        ) : google ? (
          <div className="stack">
            <a
              className="btn btn-primary"
              href={API_BASE_URL + "/api/v1/auth/google/sign-in"}
            >
              Sign in with Google
            </a>
            <p className="small muted">
              Read-only access to Gmail and Calendar. You choose whether to
              enable Gemini after signing in.
            </p>
          </div>
        ) : (
          <form className="stack" onSubmit={handleSubmit}>
            <div className="field">
              <label className="field-label" htmlFor="login-username">
                Username
              </label>
              <input
                id="login-username"
                name="username"
                type="text"
                className="input"
                autoComplete="username"
                required
                value={username}
                onChange={(event) => setUsername(event.target.value)}
              />
            </div>

            <div className="field">
              <label className="field-label" htmlFor="login-password">
                Password
              </label>
              <input
                id="login-password"
                name="password"
                type="password"
                className="input"
                autoComplete="current-password"
                placeholder="Enter your password"
                required
                value={password}
                onChange={(event) => setPassword(event.target.value)}
              />
            </div>

            <button
              type="submit"
              className="btn btn-primary"
              disabled={submitting}
            >
              {submitting ? "Signing in…" : "Sign in"}
            </button>
          </form>
        )}
      </div>
    </div>
  );
}
