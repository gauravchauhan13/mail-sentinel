"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { useAppSession } from "../../components/AppShell";
import { createApproval, proposeSlots } from "../../lib/api";
import {
  extractBareEmail,
  formatDateTime,
  getErrorMessage,
} from "../../lib/format";
import type { FreeBusyInterval, ProposedSlot } from "../../lib/types";

function toLocalDateTimeInput(date: Date): string {
  const pad = (value: number) => String(value).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function defaultWindow(): { start: string; end: string } {
  const start = new Date();
  start.setDate(start.getDate() + 1);
  start.setHours(9, 0, 0, 0);
  const end = new Date(start);
  end.setDate(end.getDate() + 3);
  end.setHours(17, 0, 0, 0);
  return { start: toLocalDateTimeInput(start), end: toLocalDateTimeInput(end) };
}

export default function CalendarPage() {
  const { accounts } = useAppSession();
  const [accountId, setAccountId] = useState("");
  const [windowStart, setWindowStart] = useState(() => defaultWindow().start);
  const [windowEnd, setWindowEnd] = useState(() => defaultWindow().end);
  const [durationMinutes, setDurationMinutes] = useState(30);
  const [timezone, setTimezone] = useState("UTC");
  const [summary, setSummary] = useState("Executive sync");
  const [attendeesRaw, setAttendeesRaw] = useState("");
  const [description, setDescription] = useState("Agenda to be finalized prior to meeting.");
  const [slots, setSlots] = useState<ProposedSlot[]>([]);
  const [busyIntervals, setBusyIntervals] = useState<FreeBusyInterval[]>([]);
  const [hasSearched, setHasSearched] = useState(false);
  const [searching, setSearching] = useState(false);
  const [proposingStart, setProposingStart] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ kind: "success" | "danger" | "info"; text: string } | null>(null);

  useEffect(() => {
    if (!accountId && accounts.length > 0) {
      setAccountId(accounts[0].id);
    }
  }, [accounts, accountId]);

  async function handleSearchSlots(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!accountId) {
      setFeedback({ kind: "info", text: "Connect an account before checking availability." });
      return;
    }

    const startIso = new Date(windowStart).toISOString();
    const endIso = new Date(windowEnd).toISOString();
    if (new Date(endIso).getTime() <= new Date(startIso).getTime()) {
      setFeedback({ kind: "danger", text: "Window end must be after window start." });
      return;
    }

    setSearching(true);
    setFeedback(null);
    try {
      const response = await proposeSlots({
        account_id: accountId,
        window_start: startIso,
        window_end: endIso,
        duration_minutes: durationMinutes,
        timezone: timezone.trim() || "UTC",
        calendar_id: "primary",
        max_slots: 8,
      });
      setSlots(response.slots);
      setBusyIntervals(response.busy_intervals);
      setHasSearched(true);
      setFeedback({
        kind: "success",
        text: `Found ${response.slots.length} proposed slot(s) and ${response.busy_intervals.length} busy interval(s).`,
      });
    } catch (err) {
      setFeedback({ kind: "danger", text: getErrorMessage(err) });
    } finally {
      setSearching(false);
    }
  }

  async function handleProposeInvite(slot: ProposedSlot) {
    if (!accountId) {
      return;
    }
    const cleanSummary = summary.trim();
    if (!cleanSummary) {
      setFeedback({ kind: "danger", text: "Meeting summary is required." });
      return;
    }

    const attendees: string[] = [];
    if (attendeesRaw.trim()) {
      for (const token of attendeesRaw.split(",")) {
        const trimmed = token.trim();
        if (!trimmed) {
          continue;
        }
        const bare = extractBareEmail(trimmed);
        if (!bare) {
          setFeedback({
            kind: "danger",
            text: `Invalid attendee email address: "${trimmed}".`,
          });
          return;
        }
        attendees.push(bare);
      }
    }

    setProposingStart(slot.start);
    setFeedback(null);
    try {
      const created = await createApproval({
        account_id: accountId,
        action_type: "create_calendar_event",
        payload: {
          summary: cleanSummary,
          start: slot.start,
          end: slot.end,
          attendees,
          description: description.trim(),
          calendar_id: "primary",
        },
      });
      setFeedback({
        kind: "success",
        text: `Invite proposal queued for approval (${created.id.slice(0, 8)}, status: ${created.status}). Review on the Approvals page.`,
      });
    } catch (err) {
      setFeedback({ kind: "danger", text: getErrorMessage(err) });
    } finally {
      setProposingStart(null);
    }
  }

  return (
    <div className="stack">
      <div className="page-header">
        <div>
          <h1 className="page-title">Calendar Availability & Slot Picker</h1>
          <p className="page-description">
            Inspect free/busy intervals, compute DST-aware candidate slots, and queue calendar
            invites for human approval.
          </p>
        </div>
      </div>

      {feedback ? (
        <div
          className={`banner banner-${feedback.kind}`}
          role={feedback.kind === "danger" ? "alert" : "status"}
        >
          <span>{feedback.text}</span>
          {feedback.kind === "success" && feedback.text.includes("Approvals page") ? (
            <>
              {" "}
              <Link href="/approvals" style={{ fontWeight: 700, textDecoration: "underline" }}>
                Open Approvals
              </Link>
            </>
          ) : null}
        </div>
      ) : null}

      <section className="card">
        <h2 className="section-title">Search Available Slots</h2>
        <form className="stack" onSubmit={handleSearchSlots}>
          <div className="form-grid">
            <div className="field">
              <label className="field-label" htmlFor="cal-account">
                Account
              </label>
              <select
                id="cal-account"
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
              <label className="field-label" htmlFor="cal-start">
                Window Start
              </label>
              <input
                id="cal-start"
                type="datetime-local"
                className="input"
                required
                value={windowStart}
                onChange={(event) => setWindowStart(event.target.value)}
              />
            </div>

            <div className="field">
              <label className="field-label" htmlFor="cal-end">
                Window End
              </label>
              <input
                id="cal-end"
                type="datetime-local"
                className="input"
                required
                value={windowEnd}
                onChange={(event) => setWindowEnd(event.target.value)}
              />
            </div>

            <div className="field">
              <label className="field-label" htmlFor="cal-duration">
                Duration (minutes)
              </label>
              <input
                id="cal-duration"
                type="number"
                min={15}
                max={240}
                step={15}
                className="input"
                required
                value={durationMinutes}
                onChange={(event) => setDurationMinutes(Number(event.target.value))}
              />
            </div>

            <div className="field">
              <label className="field-label" htmlFor="cal-timezone">
                Timezone (IANA)
              </label>
              <input
                id="cal-timezone"
                type="text"
                className="input"
                placeholder="UTC"
                required
                value={timezone}
                onChange={(event) => setTimezone(event.target.value)}
              />
            </div>
          </div>

          <div className="form-grid">
            <div className="field">
              <label className="field-label" htmlFor="cal-summary">
                Proposed Invite Summary
              </label>
              <input
                id="cal-summary"
                type="text"
                className="input"
                required
                value={summary}
                onChange={(event) => setSummary(event.target.value)}
              />
            </div>

            <div className="field">
              <label className="field-label" htmlFor="cal-attendees">
                Attendees (comma-separated emails)
              </label>
              <input
                id="cal-attendees"
                type="text"
                className="input"
                placeholder="partner@example.com, ops@example.com"
                value={attendeesRaw}
                onChange={(event) => setAttendeesRaw(event.target.value)}
              />
            </div>
          </div>

          <div className="field">
            <label className="field-label" htmlFor="cal-description">
              Invite Description
            </label>
            <textarea
              id="cal-description"
              className="textarea"
              value={description}
              onChange={(event) => setDescription(event.target.value)}
            />
          </div>

          <div>
            <button type="submit" className="btn btn-primary" disabled={searching}>
              {searching ? "Checking availability…" : "Find Proposed Slots"}
            </button>
          </div>
        </form>
      </section>

      {hasSearched ? (
        <div className="grid-2">
          <section className="card stack-sm">
            <h2 className="section-title">Proposed Meeting Slots ({slots.length})</h2>
            {slots.length === 0 ? (
              <div className="muted">
                No non-overlapping working-hour slots found in this range.
              </div>
            ) : (
              <div className="stack-sm">
                {slots.map((slot) => (
                  <div key={slot.start} className="slot-item">
                    <div className="stack-sm" style={{ gap: 2 }}>
                      <strong className="mono">{slot.local_start}</strong>
                      <span className="small muted">
                        to {slot.local_end} ({slot.timezone})
                      </span>
                    </div>
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      onClick={() => {
                        void handleProposeInvite(slot);
                      }}
                      disabled={proposingStart === slot.start}
                    >
                      {proposingStart === slot.start
                        ? "Queueing…"
                        : "Propose Invite for Approval"}
                    </button>
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="card stack-sm">
            <h2 className="section-title">Busy Intervals ({busyIntervals.length})</h2>
            {busyIntervals.length === 0 ? (
              <div className="muted">No busy intervals reported in this window.</div>
            ) : (
              <div className="stack-sm">
                {busyIntervals.map((interval, index) => (
                  <div key={`${interval.start}-${index}`} className="slot-item">
                    <div>
                      <strong>{formatDateTime(interval.start)}</strong>
                      <span className="muted"> → </span>
                      <strong>{formatDateTime(interval.end)}</strong>
                    </div>
                    <span className="badge badge-warning">Busy</span>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      ) : null}
    </div>
  );
}
