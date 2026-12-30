"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
} from "react";
import type { ReactNode } from "react";
import {
  Activity,
  CalendarDays,
  CheckCheck,
  ClipboardList,
  LayoutDashboard,
  LogOut,
  Mail,
  Menu,
  PanelLeftClose,
  PanelLeftOpen,
  Settings2,
  X,
} from "lucide-react";
import { apiFetch, getMe, listAccounts, logout } from "../lib/api";
import { getErrorMessage } from "../lib/format";
import type { AccountSummary, UserSession } from "../lib/types";
import { LoginForm } from "./LoginForm";

interface AppSessionContextValue {
  session: UserSession;
  accounts: AccountSummary[];
  mockMode: boolean;
  mailWrites: boolean;
  refreshAccounts: () => Promise<AccountSummary[]>;
  setMockMode: (value: boolean) => void;
}

const AppSessionContext = createContext<AppSessionContextValue | null>(null);

export function useAppSession(): AppSessionContextValue {
  const ctx = useContext(AppSessionContext);
  if (!ctx) {
    throw new Error("useAppSession must be used within AppShell");
  }
  return ctx;
}

const NAV_ITEMS = [
  { href: "/", label: "Inbox", icon: LayoutDashboard },
  { href: "/approvals", label: "Approvals", icon: CheckCheck },
  { href: "/tasks", label: "Tasks", icon: ClipboardList },
  { href: "/calendar", label: "Calendar", icon: CalendarDays },
  { href: "/audit", label: "Audit & Jobs", icon: Activity },
  { href: "/settings", label: "Settings", icon: Settings2 },
] as const;

export function AppShell({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const [session, setSession] = useState<UserSession | null>(null);
  const [accounts, setAccounts] = useState<AccountSummary[]>([]);
  const [mailWrites, setMailWrites] = useState(false);
  const [mockMode, setMockMode] = useState(false);
  const [collapsed, setCollapsed] = useState(false);
  const [menuOpen, setMenuOpen] = useState(true);

  useEffect(() => {
    try {
      setCollapsed(localStorage.getItem("sentinel.sidebar") === "collapsed");
    } catch {
      // Navigation still works when storage is unavailable.
    }
  }, []);

  function toggleSidebar() {
    setCollapsed(!collapsed);
    try {
      localStorage.setItem(
        "sentinel.sidebar",
        collapsed ? "expanded" : "collapsed",
      );
    } catch {
      // Keep this preference in memory for this session.
    }
  }
  const [loading, setLoading] = useState(true);
  const [signingOut, setSigningOut] = useState(false);
  const [shellError, setShellError] = useState<string | null>(null);

  const loadMode = useCallback(async () => {
    const mode = await apiFetch<{ mock_mode: boolean; mail_writes: boolean }>(
      "/api/v1/jobs/operations",
    );
    setMockMode(mode.mock_mode);
    setMailWrites(mode.mail_writes);
  }, []);

  const refreshAccounts = useCallback(async (): Promise<AccountSummary[]> => {
    const items = await listAccounts();
    setAccounts(items);

    return items;
  }, []);

  useEffect(() => {
    let active = true;
    async function bootstrap() {
      try {
        const current = await getMe();
        if (!active) {
          return;
        }
        setSession(current);
        try {
          const items = await listAccounts();
          if (active) {
            setAccounts(items);
            await loadMode();
          }
        } catch (err) {
          if (active) {
            setShellError(getErrorMessage(err));
          }
        }
      } catch {
        if (active) {
          setSession(null);
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    }
    void bootstrap();
    return () => {
      active = false;
    };
  }, [loadMode]);

  async function handleLoginSuccess(nextSession: UserSession) {
    setLoading(true);
    setSession(nextSession);
    setShellError(null);
    try {
      await Promise.all([refreshAccounts(), loadMode()]);
    } catch (err) {
      setShellError(getErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }

  async function handleLogout() {
    setSigningOut(true);
    setShellError(null);
    try {
      await logout();
    } catch {
      // Session cookie/CSRF state cleared client-side regardless of server status.
    } finally {
      setSession(null);
      setAccounts([]);
      setSigningOut(false);
    }
  }

  if (loading) {
    return <div className="loading-state">Checking secure session…</div>;
  }

  if (!session) {
    return <LoginForm onSuccess={handleLoginSuccess} />;
  }

  const address = accounts[0]?.email_address;

  return (
    <AppSessionContext.Provider
      value={{
        session,
        accounts,
        mockMode,
        mailWrites,
        refreshAccounts,
        setMockMode,
      }}
    >
      <div className={`app-shell${collapsed ? " compact" : ""}`}>
        <aside className="sidebar">
          <div className="sidebar-heading">
            <button
              className="toggle mobile-toggle"
              aria-controls="primary-nav"
              aria-label={menuOpen ? "Close menu" : "Open menu"}
              aria-expanded={menuOpen}
              onClick={() => setMenuOpen(!menuOpen)}
            >
              {menuOpen ? <X size={19} /> : <Menu size={19} />}
            </button>
            <Link href="/" className="brand" aria-label="Mail Sentinel">
              <Mail size={27} strokeWidth={2.5} />
              <span>Mail Sentinel</span>
            </Link>
            <button
              className="toggle rail-toggle"
              aria-controls="primary-nav"
              aria-expanded={!collapsed}
              onClick={toggleSidebar}
              aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
              title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            >
              {collapsed ? (
                <PanelLeftOpen size={18} />
              ) : (
                <PanelLeftClose size={18} />
              )}
            </button>
          </div>
          <nav
            id="primary-nav"
            className={menuOpen ? "" : "menu-closed"}
            aria-label="Primary navigation"
          >
            {NAV_ITEMS.map(({ href, label, icon: Icon }) => (
              <Link
                key={href}
                href={href}
                aria-label={label}
                title={label}
                aria-current={pathname === href ? "page" : undefined}
              >
                <span>
                  <Icon size={17} strokeWidth={2.1} />
                </span>
                <span className="nav-text">{label}</span>
              </Link>
            ))}
          </nav>
          <div className="identity">
            <span className="portrait">
              {(address || session.username).slice(0, 2).toUpperCase()}
            </span>
            <strong>{session.username}</strong>
            <small title={address}>
              {address ||
                (mockMode ? "Demo workspace" : "No account connected")}
            </small>
          </div>
          <button
            className="exit"
            aria-label="Sign out"
            title="Sign out"
            disabled={signingOut}
            onClick={handleLogout}
          >
            <LogOut size={16} />
            <span>{signingOut ? "Signing out..." : "Sign out"}</span>
          </button>
        </aside>

        <main className="main-container">
          {shellError ? (
            <div
              className="banner banner-warning"
              role="alert"
              style={{ marginBottom: 18 }}
            >
              {shellError}
            </div>
          ) : null}
          {children}
        </main>
      </div>
    </AppSessionContext.Provider>
  );
}
