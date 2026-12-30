"use client";

import { useAppSession } from "../../components/AppShell";
import { useCallback, useEffect, useState } from "react";
import {
  approveItem,
  executeApproval,
  listApprovals,
  rejectItem,
} from "../../lib/api";
import {
  formatDateTime,
  formatLabel,
  getErrorMessage,
  truncateHash,
} from "../../lib/format";
import type { ApprovalItem } from "../../lib/types";

function statusBadgeClass(status: string, deliveryUncertain: boolean): string {
  if (deliveryUncertain || status === "delivery_uncertain") {
    return "badge badge-warning";
  }
  switch (status) {
    case "executed":
      return "badge badge-success";
    case "approved":
      return "badge badge-indigo";
    case "pending":
      return "badge badge-info";
    case "rejected":
    case "failed":
      return "badge badge-danger";
    default:
      return "badge badge-neutral";
  }
}

function extractRecipientList(item: ApprovalItem): string[] {
  const payload = item.payload_json;
  const raw =
    item.action_type === "create_calendar_event"
      ? payload.attendees
      : payload.to;
  if (!Array.isArray(raw)) {
    return [];
  }
  return raw.filter((entry): entry is string => typeof entry === "string");
}

export default function ApprovalsPage() {
  const { mailWrites } = useAppSession();
  const [items, setItems] = useState<ApprovalItem[]>([]);
  const [statusFilter, setStatusFilter] = useState<string>("");
  const [actionFilter, setActionFilter] = useState<string>("");
  const [reasons, setReasons] = useState<Record<string, string>>({});
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{
    kind: "success" | "danger" | "warning";
    text: string;
  } | null>(null);

  const loadItems = useCallback(async () => {
    setLoading(true);
    try {
      const data = await listApprovals({
        status: statusFilter || undefined,
        action_type: actionFilter || undefined,
        limit: 100,
      });
      setItems(data);
    } catch (err) {
      setFeedback({ kind: "danger", text: getErrorMessage(err) });
    } finally {
      setLoading(false);
    }
  }, [statusFilter, actionFilter]);

  useEffect(() => {
    void loadItems();
  }, [loadItems]);

  async function handleApprove(item: ApprovalItem) {
    setBusyId(item.id);
    setFeedback(null);
    try {
      const updated = await approveItem(item.id, reasons[item.id]);
      setItems((prev) =>
        prev.map((row) => (row.id === updated.id ? updated : row)),
      );
      setFeedback({
        kind: "success",
        text:
          !mailWrites && updated.action_type === "draft_email"
            ? "Draft approved locally. Gmail writes are disabled."
            : `Approved ${formatLabel(updated.action_type)}.`,
      });
    } catch (err) {
      setFeedback({ kind: "danger", text: getErrorMessage(err) });
    } finally {
      setBusyId(null);
    }
  }

  async function handleReject(item: ApprovalItem) {
    setBusyId(item.id);
    setFeedback(null);
    try {
      const updated = await rejectItem(item.id, reasons[item.id]);
      setItems((prev) =>
        prev.map((row) => (row.id === updated.id ? updated : row)),
      );
      setFeedback({
        kind: "success",
        text: `Rejected ${formatLabel(updated.action_type)} (${updated.id.slice(0, 8)}).`,
      });
    } catch (err) {
      setFeedback({ kind: "danger", text: getErrorMessage(err) });
    } finally {
      setBusyId(null);
    }
  }

  async function handleExecute(item: ApprovalItem) {
    setBusyId(item.id);
    setFeedback(null);
    try {
      const result = await executeApproval(item.id, true);
      await loadItems();
      setFeedback({
        kind: result.delivery_uncertain ? "warning" : "success",
        text: result.delivery_uncertain
          ? `Execution completed with delivery_uncertain=true (job ${result.job_id.slice(0, 8)}). Verify externally before retrying.`
          : `Executed successfully (status: ${result.status}${result.external_ref_id ? `, ref: ${result.external_ref_id}` : ""}).`,
      });
    } catch (err) {
      setFeedback({ kind: "danger", text: getErrorMessage(err) });
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="stack">
      <div className="page-header">
        <div>
          <h1 className="page-title">HITL Approval Queue</h1>
          <p className="page-description">
            Verify recipients, payload contents, and SHA-256 checksums before
            approving or executing any external side effect.
          </p>
        </div>

        <div className="row">
          <select
            aria-label="Filter approvals by status"
            className="select"
            style={{ width: "auto" }}
            value={statusFilter}
            onChange={(event) => setStatusFilter(event.target.value)}
          >
            <option value="">All statuses</option>
            <option value="pending">Pending</option>
            <option value="approved">Approved</option>
            <option value="rejected">Rejected</option>
            <option value="executed">Executed</option>
            <option value="failed">Failed</option>
            <option value="delivery_uncertain">Delivery uncertain</option>
          </select>

          <select
            aria-label="Filter approvals by action type"
            className="select"
            style={{ width: "auto" }}
            value={actionFilter}
            onChange={(event) => setActionFilter(event.target.value)}
          >
            <option value="">All actions</option>
            <option value="send_email">Send Email</option>
            <option value="draft_email">Draft Email</option>
            <option value="create_calendar_event">Create Calendar Event</option>
          </select>

          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => {
              void loadItems();
            }}
          >
            Refresh
          </button>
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

      {loading ? (
        <div className="card empty-state">Loading approval queue…</div>
      ) : items.length === 0 ? (
        <div className="card empty-state">
          No approval items match the current filters.
        </div>
      ) : (
        <div className="stack">
          {items.map((item) => {
            const recipients = extractRecipientList(item);
            const uncertain =
              item.delivery_uncertain || item.status === "delivery_uncertain";
            const isBusy = busyId === item.id;

            return (
              <section
                key={item.id}
                className={`card stack${uncertain ? " card-warning" : ""}`}
                data-testid={`approval-card-${item.id}`}
              >
                <div className="row-between">
                  <div className="row">
                    <span className="badge badge-indigo">
                      {formatLabel(item.action_type)}
                    </span>
                    <span className={statusBadgeClass(item.status, uncertain)}>
                      {formatLabel(item.status)}
                    </span>
                    {uncertain ? (
                      <span className="badge badge-warning" role="status">
                        delivery_uncertain
                      </span>
                    ) : null}
                  </div>
                  <div className="mono muted" title={item.payload_sha256}>
                    sha256: {truncateHash(item.payload_sha256, 16)}
                  </div>
                </div>

                <div className="banner banner-warning">
                  <div className="banner-title">
                    Recipient Verification Required
                  </div>
                  <div>
                    Confirm exact{" "}
                    {item.action_type === "create_calendar_event"
                      ? "attendees"
                      : "recipients"}{" "}
                    before approving:{" "}
                    {recipients.length > 0
                      ? recipients.join(", ")
                      : "(none specified)"}
                  </div>
                </div>

                {uncertain ? (
                  <div className="banner banner-warning" role="alert">
                    <div className="banner-title">
                      Delivery Outcome Uncertain
                    </div>
                    <div>
                      The provider request may have succeeded before the
                      response timed out. Inspect the target mailbox or calendar
                      manually before creating another approval.
                    </div>
                  </div>
                ) : null}

                <pre className="payload-box">
                  {JSON.stringify(item.payload_json, null, 2)}
                </pre>

                <div className="row small muted">
                  <span>ID: {item.id.slice(0, 8)}</span>
                  <span>Created: {formatDateTime(item.created_at)}</span>
                  <span>Attempts: {item.execution_attempts}</span>
                  {item.source_email_id ? (
                    <span className="mono">
                      Source email: {item.source_email_id.slice(0, 8)}
                    </span>
                  ) : null}
                  {item.decided_by ? (
                    <span>
                      Decided by {item.decided_by} (
                      {formatDateTime(item.decided_at)})
                    </span>
                  ) : null}
                  {item.external_ref_id ? (
                    <span className="badge badge-success mono">
                      external_ref_id: {item.external_ref_id}
                    </span>
                  ) : null}
                </div>

                {item.decision_reason ? (
                  <div className="small muted">
                    Decision reason: {item.decision_reason}
                  </div>
                ) : null}
                {item.last_error ? (
                  <div className="banner banner-danger small">
                    Last error: {item.last_error}
                  </div>
                ) : null}

                {item.status === "pending" ? (
                  <div className="stack-sm">
                    <div className="field">
                      <label
                        className="field-label"
                        htmlFor={`reason-${item.id}`}
                      >
                        Decision Reason (optional)
                      </label>
                      <input
                        id={`reason-${item.id}`}
                        type="text"
                        className="input"
                        placeholder="Verified recipient and content"
                        value={reasons[item.id] ?? ""}
                        onChange={(event) =>
                          setReasons((prev) => ({
                            ...prev,
                            [item.id]: event.target.value,
                          }))
                        }
                      />
                    </div>
                    <div className="row">
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        onClick={() => {
                          void handleApprove(item);
                        }}
                        disabled={isBusy}
                      >
                        Approve
                      </button>
                      <button
                        type="button"
                        className="btn btn-danger btn-sm"
                        onClick={() => {
                          void handleReject(item);
                        }}
                        disabled={isBusy}
                      >
                        Reject
                      </button>
                    </div>
                  </div>
                ) : null}

                {item.status === "approved" &&
                item.action_type === "draft_email" &&
                mailWrites === false ? (
                  <p className="muted">
                    Draft saved in Mail Sentinel. Gmail writes are disabled.
                  </p>
                ) : item.status === "approved" ? (
                  <div className="row">
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      onClick={() => {
                        void handleExecute(item);
                      }}
                      disabled={isBusy}
                    >
                      {isBusy
                        ? "Executing…"
                        : item.action_type === "draft_email"
                          ? "Create Gmail draft"
                          : "Execute Approved Action"}
                    </button>
                  </div>
                ) : null}
              </section>
            );
          })}
        </div>
      )}
    </div>
  );
}
