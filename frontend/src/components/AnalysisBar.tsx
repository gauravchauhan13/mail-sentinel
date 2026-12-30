"use client";

import { useEffect, useState } from "react";
import { Sparkles } from "lucide-react";
import { apiFetch } from "../lib/api";
import { getErrorMessage } from "../lib/format";

interface Progress {
  total: number;
  analyzed: number;
  pending: number;
  stalled?: boolean;
  provider_status?: number | null;
  failed: number;
  local: boolean;
  inline: boolean;
  enabled: boolean;
  provider: string;
}

interface Props {
  accountId: string;
  refresh: (id: string) => Promise<void>;
  onBusy: (busy: boolean) => void;
  disabled: boolean;
}

export function AnalysisBar({ accountId, refresh, onBusy, disabled }: Props) {
  const [status, setStatus] = useState<Progress | null>(null);
  const [error, setError] = useState("");
  const [attempt, setAttempt] = useState(0);
  const [starting, setStarting] = useState(false);

  useEffect(() => {
    let disposed = false;
    let timer: ReturnType<typeof setTimeout>;
    let lastCount = -1;
    let polls = 0;
    const path = "/api/v1/accounts/" + encodeURIComponent(accountId);

    async function check(first: boolean) {
      try {
        let next = await apiFetch<Progress>(path + "/analysis");
        if (disposed) return;
        if (
          first &&
          next.enabled &&
          next.total > next.analyzed &&
          (attempt > 0 ||
            (next.local &&
              next.inline &&
              next.total > next.analyzed + next.failed))
        ) {
          const params = new URLSearchParams({
            retry_failed: String(attempt > 0),
            allow_external: String(attempt > 0 && !next.local),
          });
          next = await apiFetch<Progress>(path + "/analyze-all?" + params, {
            method: "POST",
          });
          if (disposed) return;
        }
        setStarting(false);
        setStatus(next);
        onBusy(next.enabled && !next.stalled && next.pending > 0);
        if (
          (lastCount !== next.analyzed && lastCount !== -1) ||
          (first && next.analyzed > 0)
        ) {
          await refresh(accountId);
        }
        lastCount = next.analyzed;
        if (disposed || !next.enabled || next.stalled || !next.pending) return;
        if (++polls >= 300) {
          setError(
            "Analysis is still pending. Check Audit & Jobs or refresh progress.",
          );
          onBusy(false);
          return;
        }
        timer = setTimeout(() => void check(false), polls < 6 ? 1200 : 4000);
      } catch (err) {
        if (!disposed) {
          setError(getErrorMessage(err));
          setStarting(false);
          onBusy(false);
        }
      }
    }
    void check(true);
    return () => {
      disposed = true;
      clearTimeout(timer);
      onBusy(false);
    };
  }, [accountId, attempt, onBusy, refresh]);

  if (error)
    return (
      <div className="banner banner-danger strip" role="alert">
        <span>{error}</span>
        <button
          className="btn btn-secondary"
          onClick={() => {
            setError("");
            setAttempt(0);
            window.location.reload();
          }}
        >
          Refresh
        </button>
      </div>
    );
  if (!status)
    return (
      <section className="analysis-strip">
        <span role="status">Checking analysis...</span>
        <button className="btn btn-secondary" disabled>
          Analyze all
        </button>
      </section>
    );
  const busy = starting || (!status.stalled && status.pending > 0);
  const complete = status.total === status.analyzed;
  const remaining = status.total - status.analyzed;
  function start() {
    if (!status) return;
    if (
      !status.local &&
      !window.confirm(
        "Send sanitized content and metadata from up to " +
          remaining +
          " synced emails to " +
          status.provider +
          " for analysis? API charges may apply.",
      )
    )
      return;
    setStarting(true);
    onBusy(true);
    setAttempt((n) => n + 1);
  }
  return (
    <section className="analysis-strip" aria-label="Mailbox analysis">
      <Sparkles size={19} aria-hidden="true" />
      <div className="analysis-summary">
        <strong>
          {status.enabled ? status.provider : "Analysis disabled"}
        </strong>
        {!status.enabled && (
          <a href="/settings">
            <u>Review analysis settings</u>
          </a>
        )}
        <span role="status">
          {status.analyzed} of {status.total} synced emails analyzed
          {!status.total
            ? " - Sync to get started"
            : complete
              ? " - All analyzed"
              : status.pending
                ? " - " + status.pending + " pending"
                : ""}
          {status.failed ? " · " + status.failed + " failed" : ""}
        </span>
        {status.provider_status && (
          <span role="alert">
            Gemini HTTP {status.provider_status}.{" "}
            {status.provider_status === 429
              ? "Check quota and billing."
              : "Check the API key and model access before retrying."}
          </span>
        )}
        {status.stalled && (
          <span role="status">Queue paused. Select Analyze all to resume.</span>
        )}
      </div>
      <progress
        aria-label="Synced emails analyzed"
        max={status.total || 1}
        value={status.analyzed}
      />
      <button
        className="btn btn-primary"
        title={
          complete
            ? "No unprocessed emails"
            : "Analyze unprocessed emails and retry failed ones"
        }
        disabled={disabled || busy || complete || !status.enabled}
        onClick={start}
      >
        Analyze all
      </button>
    </section>
  );
}
