import { useCallback, useEffect, useMemo, useState } from "react";
import { call, endsSession, notAdminText, say, type Details, type Me } from "./api";
import { App, type Flash } from "./context";
import { BrandMark, Icon } from "./Icon";
import { Link, match, usePath } from "./router";
import { ApplicationDetail } from "./pages/ApplicationDetail";
import { Applications } from "./pages/Applications";
import { Audit } from "./pages/Audit";
import { NotFound } from "./pages/NotFound";
import { Permissions } from "./pages/Permissions";
import { RoleDetail } from "./pages/RoleDetail";
import { Roles } from "./pages/Roles";
import { Mfa, SignIn } from "./pages/SignIn";
import { UserDetail } from "./pages/UserDetail";
import { Users } from "./pages/Users";

const signedOutPaths = ["/signin", "/signin/mfa"];
const sections: [string, string][] = [
  ["/users", "Users"],
  ["/roles", "Roles"],
  ["/permissions", "Permissions"],
  ["/applications", "Applications"],
  ["/audit", "Audit"],
];

export function Root() {
  const [path, go] = usePath();
  // undefined while the first answer is pending, null when signed out.
  const [viewer, setViewer] = useState<Me | null | undefined>(undefined);
  const [flash, setFlash] = useState<Flash>({});
  // Set when /bff/me could not say who is signed in (Chabi unavailable, a
  // network error): the session may still be good, so stay put and offer a retry.
  const [meFailed, setMeFailed] = useState(false);

  const nav = useCallback((to: string, f: Flash = {}) => {
    setFlash(f);
    go(to);
  }, [go]);

  // The backend checks chabi:admin live on every /bff/me: a revoked
  // administrator is signed out there and gets not_admin.
  // Only a 401 (no session, or one that has ended) and not_admin (the backend
  // has signed the user out) mean signed out; anything else keeps the viewer.
  const refresh = useCallback(async () => {
    const r = await call<Me>("GET", "/bff/me");
    if (r.ok) {
      setMeFailed(false);
      setViewer(r.data);
      return r.data;
    }
    if (r.code === "not_admin" || r.status === 401) {
      setMeFailed(false);
      setViewer(null);
      if (r.code === "not_admin") setFlash({ error: notAdminText });
      return null;
    }
    setFlash({ error: say(r.code, r.details) });
    setMeFailed(true);
    return null;
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const fail = useCallback((code: string, details?: Details) => {
    if (code === "not_admin") {
      setViewer(null);
      nav("/signin", { error: notAdminText });
    } else if (endsSession(code)) {
      setViewer(null);
      nav("/signin", { status: "Your session ended. Sign in again." });
    } else {
      setFlash({ error: say(code, details) });
    }
  }, [nav]);

  const ctx = useMemo(() => ({ viewer: viewer ?? null, refresh, go: nav, flash: setFlash, fail }), [viewer, refresh, nav, fail]);

  // Signed out: every page but sign-in goes to /signin. Signed in: the
  // sign-in pages and / go to /users.
  const signedOutPage = signedOutPaths.includes(path);
  useEffect(() => {
    if (viewer === undefined) return;
    if (!viewer && !signedOutPage) go("/signin", true);
    if (viewer && (signedOutPage || path === "/")) go("/users", true);
  }, [viewer, path, signedOutPage, go]);

  async function signOut() {
    await call("POST", "/bff/signout");
    setViewer(null);
    nav("/signin", { status: "You are signed out." });
  }

  let page: React.ReactNode = null;
  if (viewer === undefined) {
    page = meFailed ? (
      <section className="panel">
        <p className="muted">The console could not check who is signed in.</p>
        <div className="actions-row">
          <button type="button" className="button button-secondary" onClick={() => { setFlash({}); void refresh(); }}>Try again</button>
        </div>
      </section>
    ) : <p className="muted">Loading…</p>;
  }
  else if (!viewer && signedOutPage) page = path === "/signin" ? <SignIn /> : <Mfa />;
  else if (viewer && !signedOutPage && path !== "/") page = route(path);

  return (
    <App.Provider value={ctx}>
      <a href="#main" className="skip">Skip to content</a>
      <header className="topbar">
        <div className="topbar-inner">
          <Link to="/" go={nav} className="brand">
            <BrandMark />
            Chabi Admin Console
          </Link>
          {viewer && (
            <nav aria-label="Main" className="nav">
              {sections.map(([to, label]) => (
                <Link key={to} to={to} go={nav} className="nav-link" current={path === to || path.startsWith(to + "/")}>{label}</Link>
              ))}
            </nav>
          )}
          <div className="account">
            <span className="badge">Example</span>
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
          <span>An example admin console for <a href="https://github.com/rabbicse/chabi">Chabi</a>, not a released product.</span>
          <span>Tokens and secrets never reach this page&apos;s JavaScript.</span>
        </div>
      </footer>
    </App.Provider>
  );
}

function route(path: string): React.ReactNode {
  let m: Record<string, string> | null;
  if (path === "/users") return <Users />;
  if ((m = match("/users/:id", path))) return <UserDetail key={m.id} id={m.id} />;
  if (path === "/roles") return <Roles />;
  if ((m = match("/roles/:id", path))) return <RoleDetail key={m.id} id={m.id} />;
  if (path === "/permissions") return <Permissions />;
  if (path === "/applications") return <Applications />;
  if ((m = match("/applications/:id", path))) return <ApplicationDetail key={m.id} id={m.id} />;
  if (path === "/audit") return <Audit />;
  return <NotFound />;
}
