"use client";

import Link from "next/link";
import { useState, useRef } from "react";
import { createApproval } from "../lib/api";
import { extractBareEmail, getErrorMessage } from "../lib/format";
import type { AnalyzeEmailResponse, EmailSummary } from "../lib/types";

export function ReplyEditor({
  email,
  preview,
  mailWrites,
  onClose,
}: {
  email: EmailSummary;
  preview?: AnalyzeEmailResponse;
  mailWrites: boolean;
  onClose: () => void;
}) {
  const suggestion = preview ?? email.classification;
  const recipient = extractBareEmail(email.sender);
  const [subject, setSubject] = useState(
    (
      suggestion?.proposed_reply_subject?.trim() ||
      (/^re:/i.test(email.subject)
        ? email.subject
        : "Re: " + (email.subject || "(No subject)"))
    ).slice(0, 300),
  );
  const [body, setBody] = useState(suggestion?.proposed_reply_body ?? "");
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const key = useRef("");
  if (
    email.classification?.prompt_injection_suspected ||
    preview?.prompt_injection_suspected
  )
    return <p role="alert">Reply blocked by security screening.</p>;
  async function save() {
    if (!recipient || !subject.trim() || !body.trim() || busy || saved) return;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      key.current ||= "draft:" + crypto.randomUUID();
      await createApproval({
        account_id: email.account_id,
        source_email_id: email.id,
        action_type: "draft_email",
        idempotency_key: key.current,
        payload: {
          to: [recipient],
          subject: subject.trim(),
          body,
          thread_id: email.thread_id || null,
        },
      });
      setSaved(true);
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div
      className="reply-editor stack-sm"
      role="region"
      aria-label="Reply draft"
    >
      <div className="strip">
        <strong>Reply draft</strong>
        <button
          className="btn btn-secondary btn-sm"
          disabled={busy}
          onClick={onClose}
        >
          {saved ? "Close" : "Cancel"}
        </button>
      </div>
      <span className="muted">
        {recipient
          ? "To " + recipient
          : "Missing sender address. You can still copy the reply."}
      </span>
      <label>
        Subject
        <input
          className="input"
          maxLength={300}
          value={subject}
          disabled={busy || saved}
          onChange={(e) => {
            key.current = "";
            setSubject(e.target.value);
          }}
        />
      </label>
      <label>
        Reply
        <textarea
          autoFocus
          rows={6}
          className="textarea"
          maxLength={12000}
          value={body}
          disabled={busy || saved}
          placeholder="Write your reply here"
          onChange={(e) => {
            key.current = "";
            setMessage("");
            setBody(e.target.value);
          }}
        />
      </label>
      <span className="small muted">
        {mailWrites
          ? "Saving queues a draft for review. Nothing is sent."
          : "Gmail is read-only. Save to this session’s Approvals or copy your reply."}
      </span>
      <div className="row">
        {!saved && (
          <button
            type="button"
            className="btn btn-primary"
            disabled={busy || !recipient || !body.trim() || !subject.trim()}
            onClick={save}
          >
            {busy ? "Saving…" : "Save to Approvals"}
          </button>
        )}
        <button
          type="button"
          className="btn btn-secondary"
          disabled={!body.trim()}
          onClick={async () => {
            try {
              await navigator.clipboard.writeText(body);
              setMessage("Reply copied.");
            } catch {
              setMessage("Select the reply text and copy it manually.");
            }
          }}
        >
          Copy reply
        </button>
      </div>
      {saved && (
        <div role="status">
          Draft saved.{" "}
          <Link href="/approvals">
            <u>Open Approvals</u>
          </Link>
        </div>
      )}
      {message && <span role="status">{message}</span>}
      {error && (
        <div className="banner banner-danger" role="alert">
          {error}
        </div>
      )}
    </div>
  );
}
