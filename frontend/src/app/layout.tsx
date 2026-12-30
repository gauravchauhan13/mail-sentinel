import type { Metadata } from "next";
import type { ReactNode } from "react";
import { AppShell } from "../components/AppShell";
import "@fontsource-variable/outfit/index.css";
import "./globals.css";
import "./sentinel.css";

export const metadata: Metadata = {
  title: "Executive Mail Sentinel — Autonomous Email AI Assistant",
  description:
    "Security-hardened email triage, task extraction, calendar scheduling, and human-in-the-loop approvals.",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body>
        <AppShell>{children}</AppShell>
      </body>
    </html>
  );
}
