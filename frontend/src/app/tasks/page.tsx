"use client";

import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import { useAppSession } from "../../components/AppShell";
import { createTask, listEmails, listTasks, updateTask } from "../../lib/api";
import { formatDateTime, formatLabel, getErrorMessage } from "../../lib/format";
import type { EmailSummary, PriorityLevel, TaskItem, TaskStatus } from "../../lib/types";

const STATUS_OPTIONS: TaskStatus[] = ["open", "in_progress", "done", "dismissed"];
const PRIORITY_OPTIONS: PriorityLevel[] = ["low", "medium", "high", "urgent"];

function priorityBadgeClass(priority: string): string {
  switch (priority) {
    case "urgent":
      return "badge badge-danger";
    case "high":
      return "badge badge-warning";
    case "medium":
      return "badge badge-info";
    default:
      return "badge badge-neutral";
  }
}

export default function TasksPage() {
  const { accounts } = useAppSession();
  const [tasks, setTasks] = useState<TaskItem[]>([]);
  const [emails, setEmails] = useState<EmailSummary[]>([]);
  const [statusFilter, setStatusFilter] = useState("");
  const [priorityFilter, setPriorityFilter] = useState("");
  const [loading, setLoading] = useState(true);
  const [updatingId, setUpdatingId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ kind: "success" | "danger"; text: string } | null>(null);

  const [accountId, setAccountId] = useState("");
  const [sourceEmailId, setSourceEmailId] = useState("");
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [owner, setOwner] = useState("");
  const [dueAt, setDueAt] = useState("");
  const [priority, setPriority] = useState<PriorityLevel>("medium");
  const [creating, setCreating] = useState(false);

  useEffect(() => {
    if (!accountId && accounts.length > 0) {
      setAccountId(accounts[0].id);
    }
  }, [accounts, accountId]);

  const loadTasks = useCallback(async () => {
    setLoading(true);
    try {
      const data = await listTasks({
        status: statusFilter || undefined,
        priority: priorityFilter || undefined,
        limit: 100,
      });
      setTasks(data);
    } catch (err) {
      setFeedback({ kind: "danger", text: getErrorMessage(err) });
    } finally {
      setLoading(false);
    }
  }, [statusFilter, priorityFilter]);

  useEffect(() => {
    void loadTasks();
  }, [loadTasks]);

  useEffect(() => {
    let active = true;
    async function loadEmailsForSelect() {
      try {
        const list = await listEmails({ limit: 50 });
        if (active) {
          setEmails(list);
          if (list.length > 0) {
            setSourceEmailId((prev) => prev || list[0].id);
          }
        }
      } catch {
        // Optional helper dropdown; user can still supply UUID directly.
      }
    }
    void loadEmailsForSelect();
    return () => {
      active = false;
    };
  }, []);

  async function handleStatusChange(taskId: string, nextStatus: TaskStatus) {
    setUpdatingId(taskId);
    setFeedback(null);
    try {
      const updated = await updateTask(taskId, { status: nextStatus });
      setTasks((prev) => prev.map((task) => (task.id === updated.id ? updated : task)));
      setFeedback({
        kind: "success",
        text: `Updated task status to ${formatLabel(updated.status)}.`,
      });
    } catch (err) {
      setFeedback({ kind: "danger", text: getErrorMessage(err) });
    } finally {
      setUpdatingId(null);
    }
  }

  async function handleCreateTask(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!accountId || !sourceEmailId.trim() || !title.trim()) {
      setFeedback({
        kind: "danger",
        text: "Account, source email ID, and task title are required.",
      });
      return;
    }

    setCreating(true);
    setFeedback(null);
    try {
      const parsedDue = dueAt ? new Date(dueAt).toISOString() : null;
      const created = await createTask({
        account_id: accountId,
        source_email_id: sourceEmailId.trim(),
        title: title.trim(),
        description: description.trim(),
        owner: owner.trim() || null,
        due_at: parsedDue,
        priority,
      });
      setTasks((prev) => [created, ...prev]);
      setTitle("");
      setDescription("");
      setOwner("");
      setDueAt("");
      setFeedback({ kind: "success", text: `Created task "${created.title}".` });
    } catch (err) {
      setFeedback({ kind: "danger", text: getErrorMessage(err) });
    } finally {
      setCreating(false);
    }
  }

  return (
    <div className="stack">
      <div className="page-header">
        <div>
          <h1 className="page-title">Tasks</h1>
          <p className="page-description">
            Extracted and manual action items linked directly to their source email IDs.
          </p>
        </div>

        <div className="row">
          <select
            aria-label="Filter tasks by status"
            className="select"
            style={{ width: "auto" }}
            value={statusFilter}
            onChange={(event) => setStatusFilter(event.target.value)}
          >
            <option value="">All statuses</option>
            <option value="open">Open</option>
            <option value="in_progress">In Progress</option>
            <option value="done">Done</option>
            <option value="dismissed">Dismissed</option>
          </select>

          <select
            aria-label="Filter tasks by priority"
            className="select"
            style={{ width: "auto" }}
            value={priorityFilter}
            onChange={(event) => setPriorityFilter(event.target.value)}
          >
            <option value="">All priorities</option>
            {PRIORITY_OPTIONS.map((level) => (
              <option key={level} value={level}>
                {formatLabel(level)}
              </option>
            ))}
          </select>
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

      <section className="card">
        <h2 className="section-title">Create Manual Task</h2>
        <form className="stack" onSubmit={handleCreateTask}>
          <div className="form-grid">
            <div className="field">
              <label className="field-label" htmlFor="task-account">
                Account
              </label>
              <select
                id="task-account"
                className="select"
                required
                value={accountId}
                onChange={(event) => setAccountId(event.target.value)}
              >
                <option value="">Select account…</option>
                {accounts.map((account) => (
                  <option key={account.id} value={account.id}>
                    {account.email_address}
                  </option>
                ))}
              </select>
            </div>

            <div className="field">
              <label className="field-label" htmlFor="task-source-email">
                Source Email
              </label>
              {emails.length > 0 ? (
                <select
                  id="task-source-email"
                  className="select"
                  required
                  value={sourceEmailId}
                  onChange={(event) => setSourceEmailId(event.target.value)}
                >
                  {emails.map((email) => (
                    <option key={email.id} value={email.id}>
                      {email.subject} ({email.id.slice(0, 8)})
                    </option>
                  ))}
                </select>
              ) : (
                <input
                  id="task-source-email"
                  type="text"
                  className="input mono"
                  placeholder="UUID of ingested email"
                  required
                  value={sourceEmailId}
                  onChange={(event) => setSourceEmailId(event.target.value)}
                />
              )}
            </div>

            <div className="field">
              <label className="field-label" htmlFor="task-priority">
                Priority
              </label>
              <select
                id="task-priority"
                className="select"
                value={priority}
                onChange={(event) => setPriority(event.target.value as PriorityLevel)}
              >
                {PRIORITY_OPTIONS.map((level) => (
                  <option key={level} value={level}>
                    {formatLabel(level)}
                  </option>
                ))}
              </select>
            </div>

            <div className="field">
              <label className="field-label" htmlFor="task-due">
                Due Date (optional)
              </label>
              <input
                id="task-due"
                type="datetime-local"
                className="input"
                value={dueAt}
                onChange={(event) => setDueAt(event.target.value)}
              />
            </div>
          </div>

          <div className="form-grid">
            <div className="field">
              <label className="field-label" htmlFor="task-title">
                Title
              </label>
              <input
                id="task-title"
                type="text"
                className="input"
                required
                placeholder="Send Q4 roadmap summary"
                value={title}
                onChange={(event) => setTitle(event.target.value)}
              />
            </div>

            <div className="field">
              <label className="field-label" htmlFor="task-owner">
                Owner (optional)
              </label>
              <input
                id="task-owner"
                type="text"
                className="input"
                placeholder="alex.morgan@mockmail.local"
                value={owner}
                onChange={(event) => setOwner(event.target.value)}
              />
            </div>
          </div>

          <div className="field">
            <label className="field-label" htmlFor="task-description">
              Description
            </label>
            <textarea
              id="task-description"
              className="textarea"
              placeholder="Context and acceptance notes"
              value={description}
              onChange={(event) => setDescription(event.target.value)}
            />
          </div>

          <div>
            <button type="submit" className="btn btn-primary" disabled={creating}>
              {creating ? "Creating…" : "Add Task"}
            </button>
          </div>
        </form>
      </section>

      {loading ? (
        <div className="card empty-state">Loading tasks…</div>
      ) : tasks.length === 0 ? (
        <div className="card empty-state">No tasks match the selected filters.</div>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Task</th>
                <th>Source Email</th>
                <th>Priority</th>
                <th>Owner</th>
                <th>Due</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {tasks.map((task) => (
                <tr key={task.id}>
                  <td>
                    <div style={{ fontWeight: 600 }}>{task.title}</div>
                    {task.description ? (
                      <div className="small muted">{task.description}</div>
                    ) : null}
                  </td>
                  <td className="mono">{task.source_email_id.slice(0, 8)}</td>
                  <td>
                    <span className={priorityBadgeClass(task.priority)}>
                      {formatLabel(task.priority)}
                    </span>
                  </td>
                  <td>{task.owner || "—"}</td>
                  <td>{formatDateTime(task.due_at)}</td>
                  <td>
                    <select
                      aria-label={`Status for ${task.title}`}
                      className="select"
                      style={{ minWidth: 132 }}
                      value={task.status}
                      disabled={updatingId === task.id}
                      onChange={(event) => {
                        void handleStatusChange(task.id, event.target.value as TaskStatus);
                      }}
                    >
                      {STATUS_OPTIONS.map((option) => (
                        <option key={option} value={option}>
                          {formatLabel(option)}
                        </option>
                      ))}
                      {task.status === "cancelled" ? (
                        <option value="cancelled">cancelled</option>
                      ) : null}
                    </select>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
