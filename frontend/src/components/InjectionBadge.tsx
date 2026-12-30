"use client";

interface InjectionBadgeProps {
  suspected: boolean;
  signals?: string[];
  variant?: "badge" | "banner";
}

export function InjectionBadge({
  suspected,
  signals = [],
  variant = "badge",
}: InjectionBadgeProps) {
  if (!suspected) {
    if (variant === "banner") {
      return null;
    }
    return <span className="badge badge-success">Injection Check Clear</span>;
  }

  if (variant === "banner") {
    return (
      <div className="banner banner-danger" role="alert" aria-label="Prompt injection warning">
        <div className="banner-title">
          Security Warning: Prompt Injection Suspected
        </div>
        <div>
          Untrusted content triggered security heuristics. One-click AI reply drafting is
          disabled for this email. Inspect all fields carefully before taking any manual action.
        </div>
        {signals.length > 0 ? (
          <ul className="signal-list">
            {signals.map((signal, index) => (
              <li key={`${index}-${signal}`}>{signal}</li>
            ))}
          </ul>
        ) : null}
      </div>
    );
  }

  return (
    <span className="badge badge-danger" role="status">
      Prompt Injection Suspected
    </span>
  );
}
