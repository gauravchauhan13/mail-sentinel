"use client";

import { useState } from "react";
import { formatDateTime, formatLabel } from "../lib/format";
import type { AnalyzeEmailResponse, EmailSummary } from "../lib/types";
import { InjectionBadge } from "./InjectionBadge";

interface EmailCardProps {
  email: EmailSummary;
  analysisPreview?: AnalyzeEmailResponse | null;
  analyzing?: boolean;
  draftingBlocked?: boolean;
  onAnalyze?: (emailId: string) => void;
  onQueueReply?: (email: EmailSummary) => void;
}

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

export function EmailCard({
  email,
  analysisPreview,
  analyzing = false,
  draftingBlocked = false,
  onAnalyze,
  onQueueReply,
}: EmailCardProps) {
  const [expanded, setExpanded] = useState(false);

  const classification = email.classification;
  const suspected = Boolean(
    classification?.prompt_injection_suspected ||
      analysisPreview?.prompt_injection_suspected,
  );
  const signals =
    analysisPreview?.injection_signals &&
    analysisPreview.injection_signals.length > 0
      ? analysisPreview.injection_signals
      : (classification?.injection_signals_json ?? []);
  const category =
    analysisPreview?.category ?? classification?.category ?? null;
  const priority =
    analysisPreview?.priority ?? classification?.priority ?? null;
  const confidence =
    analysisPreview?.confidence ?? classification?.confidence ?? null;
  const rationale =
    analysisPreview?.rationale || classification?.rationale || "";
  const requiresReply =
    analysisPreview?.requires_reply ?? classification?.requires_reply ?? false;
  const meetingIntent =
    analysisPreview?.meeting_intent ?? classification?.meeting_intent ?? false;

  return (
    <article
      className={`card stack${suspected ? " card-danger" : ""}`}
      data-testid={`email-card-${email.id}`}
    >
      <div className="row-between">
        <div className="stack-sm" style={{ flex: 1, minWidth: 220 }}>
          <h3 className="email-subject">{email.subject}</h3>
          <div className="email-meta">
            <span>From: {email.sender}</span>
            {" · "}
            <span>{formatDateTime(email.received_at)}</span>
          </div>
        </div>

        <div className="row">
          {classification || analysisPreview ? (
            <InjectionBadge suspected={suspected} />
          ) : (
            <span className="badge badge-neutral">Unanalyzed</span>
          )}
          {category ? (
            <span className="badge badge-indigo">{formatLabel(category)}</span>
          ) : null}
          {priority ? (
            <span className={priorityBadgeClass(priority)}>
              {formatLabel(priority)} priority
            </span>
          ) : null}
          {requiresReply ? (
            <span className="badge badge-info">Requires Reply</span>
          ) : null}
          {meetingIntent ? (
            <span className="badge badge-warning">Meeting Intent</span>
          ) : null}
          {confidence !== null ? (
            <span className="badge badge-neutral">
              {Math.round(confidence * 100)}% conf.
            </span>
          ) : null}
        </div>
      </div>

      {suspected ? (
        <InjectionBadge suspected={true} signals={signals} variant="banner" />
      ) : null}

      <p className="muted" style={{ margin: 0, overflowWrap: "anywhere" }}>
        {email.snippet || "(No snippet available)"}
      </p>

      {rationale ? (
        <div className="rationale-box">
          <strong>AI Triage Rationale:</strong> {rationale}
        </div>
      ) : null}

      {expanded ? (
        <div className="stack-sm">
          <div className="small muted">Sanitized Plain-Text Body</div>
          <div className="email-body">{email.body_sanitized}</div>
          {analysisPreview?.proposed_reply_body && !suspected ? (
            <div className="stack-sm">
              <div className="small muted">
                Proposed Reply Draft (
                {analysisPreview.proposed_reply_subject ?? email.subject})
              </div>
              <div className="email-body">
                {analysisPreview.proposed_reply_body}
              </div>
            </div>
          ) : null}
        </div>
      ) : null}

      <div className="row-between">
        <div className="row">
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => setExpanded((prev) => !prev)}
          >
            {expanded ? "Hide Body" : "View Sanitized Body"}
          </button>

          {onAnalyze ? (
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => onAnalyze(email.id)}
              disabled={analyzing}
            >
              {analyzing
                ? "Analyzing…"
                : classification
                  ? "Re-analyze"
                  : "Analyze"}
            </button>
          ) : null}

          {onQueueReply ? (
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => onQueueReply(email)}
              disabled={suspected || draftingBlocked}
              title={
                suspected
                  ? "Disabled because prompt injection is suspected"
                  : draftingBlocked
                    ? "Waiting for analysis"
                    : "Open an editable reply draft"
              }
            >
              Draft reply
            </button>
          ) : null}
        </div>

        <span className="mono muted">{email.id.slice(0, 8)}</span>
      </div>
    </article>
  );
}
