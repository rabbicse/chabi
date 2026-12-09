import { useCallback, useEffect, useMemo, useState } from "react";
import { call, endsSession, say, transportLabel, type Details, type Info, type Me } from "./api";
import { App, type Flash } from "./context";
import { BrandMark, Icon } from "./Icon";
import { Link, usePath } from "./router";
import { Dashboard } from "./pages/Dashboard";
import { Home } from "./pages/Home";
import { Mfa } from "./pages/Mfa";
import { NotFound } from "./pages/NotFound";
import { Reports } from "./pages/Reports";
import { Security } from "./pages/Security";
import { SessionsPage } from "./pages/Sessions";
import { SignIn } from "./pages/SignIn";
import { SignUp } from "./pages/SignUp";

const signedInPaths = ["/dashboard", "/sessions", "/security", "/reports"];
const signedOutPaths = ["/signin", "/signin/mfa", "/signup"];

export function Root() {
  const [path, go] = usePath();
  // undefined while the first answer is pending, null when signed out.
  const [viewer, setViewer] = useState<Me | null | undefined>(undefined);
  const [info, setInfo] = useState<Info | null>(null);
  const [flash, setFlash] = useState<Flash>({});

  const refresh = useCallback(async () => {
    const r = await call<Me>("GET", "/bff/me");
    const me = r.ok ? r.data : null;
    setViewer(me);
    return me;
  }, []);

  useEffect(() => {
    void refresh();
    void call<Info>("GET", "/bff/info").then((r) => r.ok && setInfo(r.data));
  }, [refresh]);

  const nav = useCallback((to: string, f: Flash = {}) => {
    setFlash(f);
    go(to);
  }, [go]);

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
    if (!viewer && signedInPaths.includes(path)) go("/signin", true);
    if (viewer && signedOutPaths.includes(path)) go("/dashboard", true);
  }, [viewer, path, go]);

  async function signOut() {
    await call("POST", "/bff/signout");
    setViewer(null);
    nav("/signin", { status: "You are signed out." });
  }

  let page: React.ReactNode;
  if (viewer === undefined) {
    page = <p className="muted">Loading…</p>;
  } else if (!viewer && signedInPaths.includes(path)) {
    page = null;
  } else if (viewer && signedOutPaths.includes(path)) {
    page = null;
  } else {
    page = route(path);
  }

  return (
    <App.Provider value={ctx}>
      <a href="#main" className="skip">Skip to content</a>
      <header className="topbar">
        <div className="topbar-inner">
          <Link to="/" go={nav} className="brand">
            <BrandMark />
            Chabi Notes
          </Link>
          {viewer && (
            <nav aria-label="Main" className="nav">
              {[["/dashboard", "Dashboard"], ["/sessions", "Sessions"], ["/security", "Security"], ["/reports", "Reports"]].map(([to, label]) => (
                <Link key={to} to={to} go={nav} className="nav-link" current={path === to}>{label}</Link>
              ))}
            </nav>
          )}
          <div className="account">
            <span className="badge" data-testid="transport">{info ? transportLabel(info.transport) : ""}</span>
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

function route(path: string): React.ReactNode {
  switch (path) {
    case "/": return <Home />;
    case "/signin": return <SignIn />;
    case "/signin/mfa": return <Mfa />;
    case "/signup": return <SignUp />;
    case "/dashboard": return <Dashboard />;
    case "/sessions": return <SessionsPage />;
    case "/security": return <Security />;
    case "/reports": return <Reports />;
    default: return <NotFound />;
  }
}
