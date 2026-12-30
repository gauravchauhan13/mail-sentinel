"use client";

import {
  ArrowUpRight,
  CalendarDays,
  CheckCheck,
  ChevronDown,
  ChevronRight,
  CircleAlert,
  Inbox,
  Mail,
  RefreshCw,
  Search,
  ShieldAlert,
  X,
} from "lucide-react";
import Link from "next/link";
import { useCallback, useEffect, useState, useRef } from "react";
import { useAppSession } from "../components/AppShell";
import { AnalysisBar } from "../components/AnalysisBar";
import { ReplyEditor } from "../components/ReplyEditor";
import { EmailCard } from "../components/EmailCard";
import {
  analyzeEmail,
  listEmails,
  mockConnectAccount,
  syncAccount,
} from "../lib/api";
import { extractBareEmail, getErrorMessage, formatLabel } from "../lib/format";
import type { AnalyzeEmailResponse, EmailSummary } from "../lib/types";

const filters = [
  { label: "All emails", icon: Inbox, match: () => true },
  {
    label: "Analyzed",
    icon: CheckCheck,
    match: (e: EmailSummary) => !!e.classification,
  },
  {
    label: "Needs action",
    icon: CircleAlert,
    match: (e: EmailSummary) =>
      !!e.classification &&
      (["urgent", "action_required"].includes(e.classification.category) ||
        e.classification.requires_reply),
  },
  {
    label: "Meetings",
    icon: CalendarDays,
    match: (e: EmailSummary) =>
      !!e.classification?.meeting_intent ||
      e.classification?.category === "meeting_request",
  },
  {
    label: "Security alerts",
    icon: ShieldAlert,
    match: (e: EmailSummary) => !!e.classification?.prompt_injection_suspected,
  },
  {
    label: "Unanalyzed",
    icon: Mail,
    match: (e: EmailSummary) => !e.classification,
  },
];

function senderName(raw: string) {
  const name = raw.split("<")[0].replaceAll('"', "").trim();
  return name && !name.includes("@")
    ? name
    : (extractBareEmail(raw) || raw).split("@")[0].replace(/[._]/g, " ");
}

function Avatar({ sender }: { sender: string }) {
  const initials = senderName(sender)
    .split(/ +/)
    .slice(0, 2)
    .map((w) => w[0])
    .join("")
    .toUpperCase();
  const tone =
    Array.from(sender).reduce((sum, c) => sum + c.charCodeAt(0), 0) % 5;
  return (
    <span className={`sender-icon tone-${tone}`} aria-hidden="true">
      {initials || "?"}
    </span>
  );
}

function ActivityChart({ emails }: { emails: EmailSummary[] }) {
  const [dayView, setDayView] = useState(
    () =>
      new Date(emails[0].received_at).toDateString() ===
      new Date(emails[emails.length - 1].received_at).toDateString(),
  );
  const latest = new Date(emails[0].received_at);
  const bins = Array.from({ length: dayView ? 8 : 7 }, (_, i) => {
    const start = new Date(latest);
    start.setHours(dayView ? i * 3 : 0, 0, 0, 0);
    if (!dayView) start.setDate(start.getDate() - 6 + i);
    const end = new Date(start);
    end.setHours(end.getHours() + (dayView ? 3 : 24));
    const items = emails.filter(
      (e) => new Date(e.received_at) >= start && new Date(e.received_at) < end,
    );
    const label = dayView
      ? start
          .toLocaleTimeString("en-US", { hour: "numeric" })
          .replace(" ", "")
          .toLowerCase()
      : start.toLocaleDateString("en-US", { weekday: "short" });
    return {
      label,
      date: start.toLocaleDateString("en-US", {
        day: "numeric",
        month: "short",
      }),
      count: items.length,
      analyzed: items.filter((e) => e.classification).length,
    };
  });
  const step = Math.max(
    1,
    Math.ceil(Math.max(...bins.map((b) => b.count)) / 4),
  );
  return (
    <section className="paper activity">
      <div className="strip">
        <h2>Mail activity</h2>
        <select
          aria-label="Activity period"
          value={dayView ? "day" : "week"}
          onChange={(e) => setDayView(e.target.value === "day")}
        >
          <option value="week">7 days</option>
          <option value="day">1 day</option>
        </select>
      </div>
      <div className="plot-caption">
        <span>
          {dayView ? bins[0].date : bins[0].date + " ? " + bins[6].date}
        </span>
        <span className="legend">Received</span>
        <span className="legend light">Analyzed</span>
      </div>
      <div className="plot">
        {[4, 3, 2, 1, 0].map((n) => (
          <span key={n} className="axis" style={{ bottom: n * 25 + "%" }}>
            {n * step}
          </span>
        ))}
        {bins.map((b) => (
          <div
            key={b.label}
            className="bin"
            tabIndex={0}
            aria-label={`${b.date} ${b.label}, ${b.count} received, ${b.analyzed} analyzed`}
          >
            <span className="tip">
              {b.count} received
              <br />
              {b.analyzed} analyzed
            </span>
            <i style={{ height: (b.count * 25) / step + "%" }} />
            <i style={{ height: (b.analyzed * 25) / step + "%" }} />
            <small>{b.label}</small>
          </div>
        ))}
      </div>
    </section>
  );
}

export default function InboxPage() {
  const { accounts, refreshAccounts, setMockMode, mockMode, mailWrites } =
    useAppSession();
  const [filter, setFilter] = useState(0);
  const [query, setQuery] = useState("");
  const [sender, setSender] = useState("");
  const [expanded, setExpanded] = useState("");
  const request = useRef(0);
  const [selectedAccountId, setSelectedAccountId] = useState<string>("");
  const [emails, setEmails] = useState<EmailSummary[]>([]);
  const [analysisMap, setAnalysisMap] = useState<
    Record<string, AnalyzeEmailResponse>
  >({});
  const [loading, setLoading] = useState(true);
  const [connecting, setConnecting] = useState(false);
  const [batchBusy, setBatchBusy] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [analyzingId, setAnalyzingId] = useState<string | null>(null);
  const [draftId, setDraftId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{
    kind: "success" | "danger" | "info";
    text: string;
  } | null>(null);

  useEffect(() => {
    if (!selectedAccountId && accounts.length > 0) {
      setSelectedAccountId(accounts[0].id);
    } else if (
      selectedAccountId &&
      accounts.length > 0 &&
      !accounts.some((account) => account.id === selectedAccountId)
    ) {
      setSelectedAccountId(accounts[0].id);
    }
  }, [accounts, selectedAccountId]);

  const loadEmails = useCallback(async (accountId?: string) => {
    const current = ++request.current;
    setLoading(true);
    try {
      const items = await listEmails({
        account_id: accountId || undefined,
        limit: 50,
      });
      if (current === request.current) setEmails(items);
    } catch (err) {
      if (current === request.current)
        setFeedback({ kind: "danger", text: getErrorMessage(err) });
    } finally {
      if (current === request.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    setEmails([]);
    setSender("");
    setFilter(0);
    setExpanded("");
    setDraftId(null);
    setQuery("");
    if (selectedAccountId) void loadEmails(selectedAccountId);
    if (!selectedAccountId) request.current++;
  }, [loadEmails, selectedAccountId]);

  async function handleMockConnect() {
    setConnecting(true);
    setFeedback(null);
    try {
      const connected = await mockConnectAccount();
      setMockMode(true);
      await refreshAccounts();
      setSelectedAccountId(connected.id);
      setFeedback({
        kind: "success",
        text: `Connected mock account ${connected.email_address}. Click Sync Now to ingest sample emails.`,
      });
    } catch (err) {
      setFeedback({ kind: "danger", text: getErrorMessage(err) });
    } finally {
      setConnecting(false);
    }
  }

  async function handleSyncNow() {
    const targetId = selectedAccountId || accounts[0]?.id;
    if (!targetId) {
      setFeedback({ kind: "info", text: "Connect an account before syncing." });
      return;
    }
    setSyncing(true);
    setFeedback(null);
    try {
      const result = await syncAccount(targetId, { execute_now: true });
      await refreshAccounts();
      await loadEmails(targetId);
      setFeedback({
        kind: result.status === "succeeded" ? "success" : "danger",
        text:
          result.status === "succeeded"
            ? "Inbox synced."
            : "Sync " + formatLabel(result.status) + ". Check Audit & Jobs.",
      });
    } catch (err) {
      setFeedback({ kind: "danger", text: getErrorMessage(err) });
    } finally {
      setSyncing(false);
    }
  }

  async function handleAnalyze(emailId: string) {
    setAnalyzingId(emailId);
    setFeedback(null);
    try {
      const analysis = await analyzeEmail(emailId);
      setAnalysisMap((prev) => ({ ...prev, [emailId]: analysis }));
      await loadEmails(selectedAccountId || undefined);
      setFeedback({
        kind: analysis.prompt_injection_suspected ? "danger" : "success",
        text: analysis.prompt_injection_suspected
          ? "Analysis flagged suspected prompt injection. Automated reply drafting is disabled."
          : `Analysis complete: ${analysis.category} (${analysis.priority} priority, ${analysis.task_count} task(s)).`,
      });
    } catch (err) {
      setFeedback({ kind: "danger", text: getErrorMessage(err) });
    } finally {
      setAnalyzingId(null);
    }
  }

  const counts = new Map<string, { raw: string; count: number }>();
  for (const email of emails) {
    const key = (extractBareEmail(email.sender) || email.sender).toLowerCase();
    const item = counts.get(key);
    counts.set(key, { raw: email.sender, count: (item?.count ?? 0) + 1 });
  }
  const top = Array.from(counts)
    .sort((a, b) => b[1].count - a[1].count)
    .slice(0, 3);
  const shown = emails.filter(
    (e) =>
      e.id === draftId ||
      (filters[filter].match(e) &&
        (!sender ||
          (extractBareEmail(e.sender) || e.sender).toLowerCase() === sender) &&
        [e.sender, e.subject, e.snippet].some((v) =>
          v.toLowerCase().includes(query.trim().toLowerCase()),
        )),
  );
  const selected = accounts.find((a) => a.id === selectedAccountId);
  const reset = () => {
    setSender("");
    setQuery("");
    setFilter(0);
  };
  return (
    <div className="dashboard">
      <div className="inbox-heading">
        <div>
          <h1>Inbox overview</h1>
          <p>
            {selected?.last_synced_at
              ? "Last synced " +
                new Date(selected.last_synced_at).toLocaleString("en-US", {
                  month: "short",
                  day: "numeric",
                  hour: "numeric",
                  minute: "2-digit",
                })
              : "Your messages and activity"}
          </p>
        </div>
        {!!accounts.length && (
          <div className="mailbox-tools">
            <select
              aria-label="Select account"
              value={selectedAccountId}
              disabled={syncing || !!analyzingId || !!draftId}
              onChange={(e) => {
                setSelectedAccountId(e.target.value);
                setFeedback(null);
              }}
            >
              {accounts.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.email_address}
                </option>
              ))}
            </select>
            <button
              className="btn btn-primary"
              disabled={syncing || batchBusy || !!analyzingId || !!draftId}
              onClick={handleSyncNow}
            >
              <RefreshCw size={15} />
              {syncing ? "Syncing..." : "Sync Now"}
            </button>
          </div>
        )}
      </div>
      {feedback && (
        <div
          className={`banner banner-${feedback.kind} strip`}
          role={feedback.kind === "danger" ? "alert" : "status"}
        >
          <span>
            {feedback.text}{" "}
            {feedback.text.includes("Approvals page") && (
              <Link href="/approvals">
                <u>Open approvals</u>
              </Link>
            )}
          </span>
          <button
            aria-label="Dismiss notification"
            onClick={() => setFeedback(null)}
          >
            <X size={16} />
          </button>
        </div>
      )}
      {selected && (
        <AnalysisBar
          key={
            selected.id +
            selected.last_synced_at +
            Object.keys(analysisMap).length
          }
          accountId={selected.id}
          refresh={loadEmails}
          onBusy={setBatchBusy}
          disabled={syncing || !!analyzingId || !!draftId}
        />
      )}
      {!accounts.length ? (
        <section className="paper welcome">
          <Mail size={40} />
          <h2>Connect your inbox</h2>
          <p>
            {mockMode
              ? "Explore the dashboard with sample messages."
              : "Connect a Google account to start syncing messages."}
          </p>
          {mockMode ? (
            <button
              className="btn btn-primary"
              disabled={connecting}
              onClick={handleMockConnect}
            >
              Mock Connect Account
            </button>
          ) : (
            <Link className="btn btn-primary" href="/settings">
              Connect Gmail <ArrowUpRight size={16} />
            </Link>
          )}
        </section>
      ) : !emails.length ? (
        <section className="paper welcome">
          <Inbox size={40} />
          <h2>{loading ? "Loading inbox..." : "No messages yet"}</h2>
          {!loading && <p>Use Sync Now to check your mailbox.</p>}
        </section>
      ) : (
        <>
          <div className="metrics" aria-label="Filter recent emails">
            {filters.map(({ label, icon: Icon, match }, i) => (
              <button
                key={label}
                aria-pressed={filter === i}
                onClick={() => {
                  reset();
                  setFilter(filter === i ? 0 : i);
                }}
              >
                <span>
                  <Icon size={19} />
                </span>
                <strong>{emails.filter(match).length}</strong>
                {label}
              </button>
            ))}
          </div>
          <div className="insights">
            <ActivityChart key={selectedAccountId} emails={emails} />
            <section className="paper senders">
              <div className="strip">
                <h2>Top senders</h2>
                <span className="subtle">{counts.size} total</span>
              </div>
              {top.map(([key, item]) => (
                <button
                  key={key}
                  aria-pressed={key === sender}
                  onClick={() => {
                    reset();
                    setSender(sender === key ? "" : key);
                  }}
                >
                  <Avatar sender={item.raw} />
                  <span className="sender-details">
                    <strong>{senderName(item.raw)}</strong>
                    <small>{key}</small>
                  </span>
                  <span className="tag">
                    {item.count} {item.count === 1 ? "email" : "emails"}
                  </span>
                </button>
              ))}
            </section>
          </div>
          <section className="paper messages">
            <div className="strip mail-toolbar">
              <h2>
                Recent emails <small>{shown.length}</small>
              </h2>
              <label className="lookup">
                <Search size={16} />
                <input
                  type="search"
                  aria-label="Search recent emails"
                  placeholder="Search emails"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                />
              </label>
              <select
                aria-label="Filter by status"
                value={filter}
                onChange={(e) => setFilter(Number(e.target.value))}
              >
                {filters.map((f, i) => (
                  <option key={f.label} value={i}>
                    {f.label}
                  </option>
                ))}
              </select>
            </div>
            {sender && (
              <button
                className="tag remove-filter"
                onClick={() => setSender("")}
              >
                {sender} <X size={14} />
              </button>
            )}
            <div className="mail-grid fields">
              <span>Sender</span>
              <span>Subject</span>
              <span>Status</span>
              <span>Received</span>
            </div>
            {!shown.length && (
              <div className="empty-state">
                No matching emails.{" "}
                <button onClick={reset}>
                  <u>Clear filters</u>
                </button>
              </div>
            )}
            {shown.map((email) => {
              const flagged = email.classification?.prompt_injection_suspected;
              const open = expanded === email.id;
              const Arrow = open ? ChevronDown : ChevronRight;
              return (
                <div key={email.id} className="mail-entry">
                  <button
                    className="mail-grid mail-line"
                    aria-expanded={open}
                    onClick={() => {
                      if (
                        draftId &&
                        !window.confirm(
                          "Close the draft editor? Unsaved changes will be lost.",
                        )
                      )
                        return;
                      setDraftId(null);
                      setExpanded(open ? "" : email.id);
                    }}
                  >
                    <span className="who">
                      <Avatar sender={email.sender} />
                      <strong title={email.sender}>
                        {senderName(email.sender)}
                      </strong>
                    </span>
                    <span className="subject">
                      {email.subject || "(No subject)"}
                    </span>
                    <span className={flagged ? "tag flagged" : "tag"}>
                      {flagged
                        ? "Security alert"
                        : formatLabel(
                            email.classification?.category || "Unanalyzed",
                          )}
                    </span>
                    <time dateTime={email.received_at}>
                      {new Date(email.received_at).toLocaleString("en-US", {
                        month: "short",
                        day: "numeric",
                        hour: "numeric",
                        minute: "2-digit",
                      })}
                    </time>
                    <Arrow size={16} />
                  </button>
                  {open && (
                    <EmailCard
                      email={email}
                      analysisPreview={analysisMap[email.id] ?? null}
                      analyzing={analyzingId === email.id}
                      onAnalyze={
                        draftId === email.id || batchBusy
                          ? undefined
                          : handleAnalyze
                      }
                      onQueueReply={
                        draftId === email.id
                          ? undefined
                          : () => setDraftId(email.id)
                      }
                      draftingBlocked={
                        (batchBusy && !email.classification) ||
                        analyzingId === email.id
                      }
                    />
                  )}
                  {open && draftId === email.id && (
                    <ReplyEditor
                      email={email}
                      preview={analysisMap[email.id]}
                      mailWrites={mailWrites}
                      onClose={() => setDraftId(null)}
                    />
                  )}
                </div>
              );
            })}
            <p className="subtle coverage">
              Overview based on up to 50 recently synced emails.
            </p>
          </section>
        </>
      )}
    </div>
  );
}
