"use client";

import Link from "next/link";
import { useState, useEffect, useRef } from "react";
import { KeyRound } from "lucide-react";
import { apiFetch } from "../lib/api";
import { getErrorMessage } from "../lib/format";

const endpoint = "/api/v1/me/gemini-key";
type Status = { configured: boolean };

export function PersonalKey({ address }: { address: string }) {
  const field = useRef<HTMLInputElement>(null);
  const [saved, setSaved] = useState<boolean | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  useEffect(() => {
    let active = true;
    apiFetch<Status>(endpoint, { cache: "no-store" })
      .then((data) => {
        if (active) setSaved(data.configured);
      })
      .catch((err) => {
        if (active) setError(getErrorMessage(err));
      });
    return () => {
      active = false;
    };
  }, []);
  async function change(remove: boolean) {
    if (busy || saved === null || !field.current) return;
    if (
      remove &&
      !window.confirm("Remove your saved key and stop future Gemini analysis?")
    )
      return;
    setBusy(true);
    setNotice("");
    setError("");
    try {
      const data = await apiFetch<Status>(
        endpoint,
        remove
          ? { method: "DELETE" }
          : {
              method: "PUT",
              headers: { "Content-Type": "text/plain" },
              body: field.current.value.trim(),
            },
      );
      setSaved(data.configured);
      setNotice(
        data.configured
          ? "Key verified and saved. You can now sync your inbox."
          : "Key removed. Gemini analysis is off.",
      );
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      if (field.current) field.current.value = "";
      setBusy(false);
    }
  }
  return (
    <section className="card stack" aria-label="Personal Gemini settings">
      <div className="row-between">
        <div className="row">
          <KeyRound size={20} aria-hidden="true" />
          <h2 className="section-title">Gemini 3.1 Flash-Lite</h2>
        </div>
        {saved !== null && (
          <span className={saved ? "badge badge-success" : "badge"}>
            {saved ? "Key saved" : "Off"}
          </span>
        )}
      </div>
      <p style={{ overflowWrap: "anywhere" }}>
        Signed in as <strong>{address}</strong> · Gmail and Calendar are
        read-only.
      </p>
      <p>
        Saving a key enables automatic analysis of newly synced messages. Mail
        Sentinel sends sanitized email text and metadata to Google using your
        quota. Charges may apply. Google may use free-tier content to improve
        its products.
      </p>
      <form
        className="stack-sm"
        onSubmit={(event) => {
          event.preventDefault();
          void change(false);
        }}
      >
        <label className="field-label" htmlFor="personal-gemini">
          {saved ? "Replace Gemini API key" : "Your Gemini API key"}
        </label>
        <input
          id="personal-gemini"
          className="input"
          ref={field}
          type="password"
          autoComplete="off"
          spellCheck={false}
          required
          minLength={20}
          maxLength={256}
          disabled={busy || saved === null}
          placeholder={
            saved
              ? "Enter a new key to replace the saved one"
              : "Paste your key here"
          }
        />
        <p className="small muted">
          We check one synthetic message before saving your key encrypted on the
          server. Your key stays saved when you sign out.{" "}
          <a
            href="https://aistudio.google.com/apikey"
            target="_blank"
            rel="noreferrer"
          >
            <u>Get a key in Google AI Studio</u>
          </a>
        </p>
        <div className="row">
          <button className="btn btn-primary" disabled={busy || saved === null}>
            {busy
              ? "Working…"
              : saved
                ? "Verify and replace"
                : "Verify and save"}
          </button>
          {saved && (
            <button
              type="button"
              className="btn btn-secondary"
              disabled={busy}
              onClick={() => void change(true)}
            >
              Remove key
            </button>
          )}
          <Link href="/" className="btn btn-secondary">
            {saved ? "Open inbox" : "Continue without AI"}
          </Link>
        </div>
      </form>
      {error && (
        <div className="banner banner-danger" role="alert">
          {error}
        </div>
      )}
      {notice && (
        <div className="banner banner-success" role="status">
          {notice}
        </div>
      )}
    </section>
  );
}
