"use client";

import { useCallback, useEffect, useState } from "react";
import { listAuditLogs, listJobs, replayJob } from "../../lib/api";
import {
  formatDateTime,
  formatLabel,
  getErrorMessage,
  truncateHash,
} from "../../lib/format";
import type { AuditLogItem, JobItem } from "../../lib/types";

function jobStatusBadgeClass(status: string): string {
  switch (status) {
    case "succeeded":
      return "badge badge-success";
    case "dead_letter":
    case "failed":
      return "badge badge-danger";
    case "partial_failure":
    case "retry_scheduled":
      return "badge badge-warning";
    case "running":
    case "queued":
      return "badge badge-info";
    default:
      return "badge badge-neutral";
  }
}

export default function AuditPage() {
  const [auditLogs, setAuditLogs] = useState<AuditLogItem[]>([]);
  const [jobs, setJobs] = useState<JobItem[]>([]);
  const [actionFilter, setActionFilter] = useState("");
  const [resourceFilter, setResourceFilter] = useState("");
  const [actorFilter, setActorFilter] = useState("");
  const [jobStatusFilter, setJobStatusFilter] = useState("");
  const [jobTypeFilter, setJobTypeFilter] = useState("");
  const [loading, setLoading] = useState(true);
  const [replayingId, setReplayingId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ kind: "success" | "danger"; text: string } | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const [auditRows, jobRows] = await Promise.all([
        listAuditLogs({
          action: actionFilter.trim() || undefined,
          resource_type: resourceFilter.trim() || undefined,
          actor_type: actorFilter || undefined,
          limit: 100,
        }),
        listJobs({
          status: jobStatusFilter || undefined,
          job_type: jobTypeFilter || undefined,
          limit: 100,
        }),
      ]);
      setAuditLogs(auditRows);
      setJobs(jobRows);
    } catch (err) {
      setFeedback({ kind: "danger", text: getErrorMessage(err) });
    } finally {
      setLoading(false);
    }
  }, [actionFilter, resourceFilter, actorFilter, jobStatusFilter, jobTypeFilter]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  async function handleReplay(jobId: string) {
    setReplayingId(jobId);
    setFeedback(null);
    try {
      const replayed = await replayJob(jobId);
      setJobs((prev) => prev.map((job) => (job.id === replayed.id ? replayed : job)));
      setFeedback({
        kind: "success",
        text: `Job ${replayed.id.slice(0, 8)} re-queued from dead letter queue.`,
      });
    } catch (err) {
      setFeedback({ kind: "danger", text: getErrorMessage(err) });
    } finally {
      setReplayingId(null);
    }
  }

  return (
    <div className="stack">
      <div className="page-header">
        <div>
          <h1 className="page-title">Audit Logs & Background Jobs</h1>
          <p className="page-description">
            Read-only append-only security trail and background worker queue diagnostics with
            dead-letter replay.
          </p>
        </div>

        <button
          type="button"
          className="btn btn-secondary"
          onClick={() => {
            void loadData();
          }}
        >
          Refresh
        </button>
      </div>

      {feedback ? (
        <div
          className={`banner banner-${feedback.kind}`}
          role={feedback.kind === "danger" ? "alert" : "status"}
        >
          {feedback.text}
        </div>
      ) : null}

      <section className="stack-sm">
        <div className="row-between">
          <h2 className="section-title" style={{ margin: 0 }}>
            Background Jobs ({jobs.length})
          </h2>
          <div className="row">
            <select
              aria-label="Filter jobs by status"
              className="select"
              style={{ width: "auto" }}
              value={jobStatusFilter}
              onChange={(event) => setJobStatusFilter(event.target.value)}
            >
              <option value="">All statuses</option>
              <option value="queued">Queued</option>
              <option value="running">Running</option>
              <option value="succeeded">Succeeded</option>
              <option value="partial_failure">Partial failure</option>
              <option value="retry_scheduled">Retry scheduled</option>
              <option value="dead_letter">Dead letter</option>
            </select>

            <select
              aria-label="Filter jobs by type"
              className="select"
              style={{ width: "auto" }}
              value={jobTypeFilter}
              onChange={(event) => setJobTypeFilter(event.target.value)}
            >
              <option value="">All types</option>
              <option value="sync_account">sync_account</option>
              <option value="ingest_message">ingest_message</option>
              <option value="analyze_email">analyze_email</option>
              <option value="execute_approval">execute_approval</option>
            </select>
          </div>
        </div>

        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Job ID</th>
                <th>Type</th>
                <th>Status</th>
                <th>Attempts</th>
                <th>Last Error</th>
                <th>Updated</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr>
                  <td colSpan={7} className="empty-state">
                    Loading jobs…
                  </td>
                </tr>
              ) : jobs.length === 0 ? (
                <tr>
                  <td colSpan={7} className="empty-state">
                    No background jobs match the current filters.
                  </td>
                </tr>
              ) : (
                jobs.map((job) => (
                  <tr key={job.id}>
                    <td className="mono">{job.id.slice(0, 8)}</td>
                    <td className="mono">{job.job_type}</td>
                    <td>
                      <span className={jobStatusBadgeClass(job.status)}>
                        {formatLabel(job.status)}
                      </span>
                    </td>
                    <td className="mono">
                      {job.attempts}/{job.max_attempts}
                    </td>
                    <td className="small muted">{job.last_error || "—"}</td>
                    <td>{formatDateTime(job.updated_at)}</td>
                    <td>
                      {job.status === "dead_letter" ? (
                        <button
                          type="button"
                          className="btn btn-primary btn-sm"
                          onClick={() => {
                            void handleReplay(job.id);
                          }}
                          disabled={replayingId === job.id}
                        >
                          {replayingId === job.id ? "Replaying…" : "Replay"}
                        </button>
                      ) : (
                        <span className="muted small">—</span>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      <section className="stack-sm">
        <div className="row-between">
          <h2 className="section-title" style={{ margin: 0 }}>
            Audit Logs ({auditLogs.length})
          </h2>
          <div className="row">
            <input
              aria-label="Filter audit logs by action"
              type="text"
              className="input"
              style={{ width: 180 }}
              placeholder="Action (e.g. auth.login)"
              value={actionFilter}
              onChange={(event) => setActionFilter(event.target.value)}
            />
            <input
              aria-label="Filter audit logs by resource type"
              type="text"
              className="input"
              style={{ width: 170 }}
              placeholder="Resource type"
              value={resourceFilter}
              onChange={(event) => setResourceFilter(event.target.value)}
            />
            <select
              aria-label="Filter audit logs by actor type"
              className="select"
              style={{ width: "auto" }}
              value={actorFilter}
              onChange={(event) => setActorFilter(event.target.value)}
            >
              <option value="">All actors</option>
              <option value="user">user</option>
              <option value="worker">worker</option>
              <option value="system">system</option>
            </select>
          </div>
        </div>

        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Actor</th>
                <th>Action</th>
                <th>Resource</th>
                <th>Payload SHA-256</th>
                <th>Correlation ID</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr>
                  <td colSpan={6} className="empty-state">
                    Loading audit trail…
                  </td>
                </tr>
              ) : auditLogs.length === 0 ? (
                <tr>
                  <td colSpan={6} className="empty-state">
                    No audit entries match the current filters.
                  </td>
                </tr>
              ) : (
                auditLogs.map((entry) => (
                  <tr key={entry.id}>
                    <td>{formatDateTime(entry.created_at)}</td>
                    <td>
                      <span className="badge badge-neutral">{entry.actor_type}</span>{" "}
                      <span className="small">{entry.actor_id}</span>
                    </td>
                    <td className="mono">{entry.action}</td>
                    <td>
                      <span className="mono">{entry.resource_type}</span>{" "}
                      <span className="small muted mono">{entry.resource_id.slice(0, 8)}</span>
                    </td>
                    <td className="mono" title={entry.payload_sha256 ?? undefined}>
                      {truncateHash(entry.payload_sha256, 12)}
                    </td>
                    <td className="mono small muted">
                      {truncateHash(entry.correlation_id, 10)}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
