"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useCallback, useEffect, useMemo, useState } from "react";
import { call, endsSession, say, type Details, type Me } from "@/lib/api";
import { App, type Flash } from "@/lib/context";
import { BrandMark, Icon } from "@/components/Icon";

const signedInPaths = ["/dashboard", "/sessions", "/security", "/reports"];
const signedOutPaths = ["/signin", "/signin/mfa", "/signup"];
const navItems = [["/dashboard", "Dashboard"], ["/sessions", "Sessions"], ["/security", "Security"], ["/reports", "Reports"]];

/**
 * The frame of every page: top bar, notices and the signed-in user. The user is read in the
 * browser from /bff/me, so the backend's refreshed cookie reaches the browser; the transport
 * badge comes from the server render.
 */
export function Shell({ transport, children }: { transport: string; children: React.ReactNode }) {
  const router = useRouter();
  const path = usePathname();
  // undefined while the first answer is pending, null when signed out.
  const [viewer, setViewer] = useState<Me | null | undefined>(undefined);
  const [flash, setFlash] = useState<Flash>({});

  const refresh = useCallback(async () => {
    const r = await call<Me>("GET", "/bff/me");
    const me = r.ok ? r.data : null;
    setViewer(me);
    return me;
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const nav = useCallback((to: string, f: Flash = {}) => {
    setFlash(f);
    router.push(to);
  }, [router]);

  const ctx = useMemo(() => ({
    viewer: viewer ?? null,
    refresh,
    signedOut: () => setViewer(null),
    go: nav,
    flash: setFlash,
    fail: (code: string, details?: Details) => {
      if (endsSession(code)) {
        setViewer(null);
        nav("/signin", { status: "Your session ended. Sign in again." });
      } else {
        setFlash({ error: say(code, details) });
      }
    },
  }), [viewer, refresh, nav]);

  // Signed-out visits to signed-in pages go to /signin; signed-in visits to the
  // sign-in pages go to /dashboard.
  useEffect(() => {
    if (viewer === undefined) return;
    if (!viewer && signedInPaths.includes(path)) router.replace("/signin");
    if (viewer && signedOutPaths.includes(path)) router.replace("/dashboard");
  }, [viewer, path, router]);

  async function signOut() {
    await call("POST", "/bff/signout");
    setViewer(null);
    nav("/signin", { status: "You are signed out." });
  }

  let page: React.ReactNode = children;
  if (viewer === undefined && (signedInPaths.includes(path) || signedOutPaths.includes(path))) {
    page = <p className="muted">Loading…</p>;
  } else if (viewer === null && signedInPaths.includes(path)) {
    page = null;
  } else if (viewer && signedOutPaths.includes(path)) {
    page = null;
  }

  return (
    <App.Provider value={ctx}>
      <a href="#main" className="skip">Skip to content</a>
      <header className="topbar">
        <div className="topbar-inner">
          <Link href="/" className="brand">
            <BrandMark />
            Chabi Notes
          </Link>
          {viewer && (
            <nav aria-label="Main" className="nav">
              {navItems.map(([to, label]) => (
                <Link key={to} href={to} className="nav-link" aria-current={path === to ? "page" : undefined}>{label}</Link>
              ))}
            </nav>
          )}
          <div className="account">
            <span className="badge" data-testid="transport">{transport}</span>
            {viewer && (
              <>
                <span className="account-email">{viewer.email}</span>
                <button type="button" className="button button-small button-bar" onClick={() => void signOut()}>Sign out</button>
              </>
            )}
          </div>
        </div>
      </header>
      <main id="main">
        <div className="page">
          <div className="region" role="status">
            {flash.status && (
              <p className="alert alert-info"><Icon name="info" /><span>{flash.status}</span></p>
            )}
          </div>
          <div className="region" role="alert">
            {flash.error && (
              <p className="alert alert-error"><Icon name="alert" /><span>{flash.error}</span></p>
            )}
          </div>
          {page}
        </div>
      </main>
      <footer className="footer">
        <div className="footer-inner">
          <span>Example application for <a href="https://github.com/rabbicse/chabi">Chabi</a>.</span>
          <span>Tokens never reach this page&apos;s JavaScript.</span>
        </div>
      </footer>
    </App.Provider>
  );
}
