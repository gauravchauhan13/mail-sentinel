import type { AccountSummary } from "./types";

export function formatDateTime(value: string | null | undefined): string {
  if (!value) {
    return "—";
  }
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) {
    return value;
  }
  return parsed.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function formatLabel(raw: string): string {
  return raw.replaceAll("_", " ");
}

export function extractBareEmail(raw: string): string | null {
  const trimmed = raw.trim();
  const angleMatch = /<([^<>\s]+@[^<>\s]+)>/.exec(trimmed);
  if (angleMatch && angleMatch[1]) {
    return angleMatch[1].trim();
  }
  if (trimmed.includes("@") && !/\s/.test(trimmed)) {
    return trimmed;
  }
  return null;
}

export function isMockAccount(account: AccountSummary): boolean {
  return (
    account.email_address.endsWith("@mockmail.local") ||
    account.email_address.endsWith("@example.test")
  );
}

export function truncateHash(hash: string | null | undefined, length = 12): string {
  if (!hash) {
    return "—";
  }
  return hash.length > length ? `${hash.slice(0, length)}…` : hash;
}

export function getErrorMessage(error: unknown): string {
  if (error instanceof Error) {
    return error.message;
  }
  return "An unexpected error occurred.";
}
