import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  adminRole, call, inFuture, seg, when,
  type EffectivePermission, type List, type One, type Role, type Session, type User,
} from "../api";
import { useApp } from "../context";
import { Link } from "../router";
import { Confirm, Empty, fetchAll, LoadFailed, StatusPill } from "../ui";

type Pending = { title: string; text: string; label: string; run: () => Promise<void> };

export function UserDetail({ id }: { id: string }) {
  const app = useApp();
  const { fail, viewer } = app;
  const base = `/bff/users/${seg(id)}`;
  const [user, setUser] = useState<User | null>(null);
  const [etag, setEtag] = useState<string | undefined>(undefined);
  const [roles, setRoles] = useState<Role[] | null>(null);
  const [effective, setEffective] = useState<EffectivePermission[] | null>(null);
  const [sessions, setSessions] = useState<Session[] | null>(null);
  const [showEnded, setShowEnded] = useState(false);
  const [allRoles, setAllRoles] = useState<Role[]>([]);
  const [pending, setPending] = useState<Pending | null>(null);
  const [busy, setBusy] = useState(false);
  // Which first loads failed; the alert region says why.
  const [failed, setFailed] = useState({ user: false, access: false, sessions: false });
  const failedPart = (part: keyof typeof failed) => setFailed((f) => ({ ...f, [part]: true }));

  // The signed-in administrator, by user ID (from /bff/me), not by email.
  const isSelf = viewer !== null && viewer.user_id === id;

  const loadUser = useCallback(async () => {
    const r = await call<One<User>>("GET", base);
    if (!r.ok) {
      failedPart("user");
      return fail(r.code, r.details);
    }
    setFailed((f) => ({ ...f, user: false }));
    setUser(r.data.data);
    setEtag(r.etag);
  }, [base, fail]);

  const loadAccess = useCallback(async () => {
    const [rr, er] = await Promise.all([
      call<List<Role>>("GET", `${base}/roles`),
      call<List<EffectivePermission>>("GET", `${base}/effective-permissions`),
    ]);
    const bad = !rr.ok ? rr : !er.ok ? er : null;
    if (bad) {
      failedPart("access");
      return fail(bad.code, bad.details);
    }
    if (!rr.ok || !er.ok) return;
    setRoles(rr.data.data ?? []);
    setEffective(er.data.data ?? []);
  }, [base, fail]);

  const loadSessions = useCallback(async () => {
    const r = await call<List<Session>>("GET", `${base}/sessions${showEnded ? "?limit=50" : "?active=true&limit=50"}`);
    if (!r.ok) {
      failedPart("sessions");
      return fail(r.code, r.details);
    }
    setSessions(r.data.data ?? []);
  }, [base, showEnded, fail]);

  useEffect(() => {
    void loadUser();
    void loadAccess();
    void fetchAll<Role>("/bff/roles").then((r) => (r.ok ? setAllRoles(r.items) : fail(r.code)));
  }, [loadUser, loadAccess, fail]);

  useEffect(() => {
    void loadSessions();
  }, [loadSessions]);

  async function setStatus(status: "active" | "disabled") {
    setBusy(true);
    app.flash({});
    const r = await call<One<User>>("PATCH", base, { status }, { ifMatch: etag });
    setBusy(false);
    if (!r.ok) return app.fail(r.code, r.details);
    setUser(r.data.data);
    setEtag(r.etag);
    app.flash({ status: status === "disabled" ? "User disabled. Their sessions were ended." : "User enabled." });
    void loadSessions();
  }

  // Disabling your own account ends every one of your sessions, this one too.
  function disable() {
    if (!isSelf) return void setStatus("disabled");
    setPending({
      title: "Disable your own account?",
      text: "You are signed in as this user. Disabling it ends all of your sessions, including this one, and another administrator must enable it again.",
      label: "Disable my account",
      run: () => setStatus("disabled"),
    });
  }

  async function unlock() {
    setBusy(true);
    app.flash({});
    const r = await call<One<User>>("POST", `${base}/unlock`);
    setBusy(false);
    if (!r.ok) return app.fail(r.code, r.details);
    app.flash({ status: "Sign-in lockout cleared." });
    await loadUser(); // for the new ETag
  }

  const resetMfa = () => setPending({
    title: "Turn off two-step sign-in?",
    text: "Only do this after checking who is asking. Their password alone will then be enough to sign in until they turn it on again. They get an email about the change.",
    label: "Turn off",
    run: async () => {
      const r = await call("DELETE", `${base}/mfa`);
      if (!r.ok) return app.fail(r.code, r.details);
      app.flash({ status: "Two-step sign-in is off for this user." });
    },
  });

  async function assign(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const roleId = String(new FormData(e.currentTarget).get("role") ?? "");
    if (!roleId) return;
    setBusy(true);
    app.flash({});
    const r = await call("PUT", `${base}/roles/${seg(roleId)}`);
    setBusy(false);
    if (!r.ok) return app.fail(r.code, r.details);
    app.flash({ status: "Role assigned. It is in the user's tokens from their next sign-in or refresh." });
    await loadAccess();
  }

  async function unassign(role: Role) {
    const r = await call("DELETE", `${base}/roles/${seg(role.id)}`);
    if (!r.ok) return app.fail(r.code, r.details);
    app.flash({ status: `Role ${role.name} removed.` });
    // Removing their own admin role signs the administrator out: /bff/me
    // answers not_admin, which shows the message and ends the session.
    if (isSelf && role.name === adminRole) {
      await app.refresh();
      return;
    }
    await loadAccess();
  }

  function remove(role: Role) {
    app.flash({});
    if (isSelf && role.name === adminRole) {
      setPending({
        title: `Remove ${adminRole} from your own account?`,
        text: "You are signed in as this user. Without this role you lose access to this console straight away, and another administrator must give it back.",
        label: "Remove my admin role",
        run: () => unassign(role),
      });
      return;
    }
    void unassign(role);
  }

  async function endSession(s: Session) {
    app.flash({});
    const r = await call("DELETE", `/bff/sessions/${seg(s.id)}`);
    if (!r.ok) return app.fail(r.code, r.details);
    app.flash({ status: "Session ended." });
    await loadSessions();
  }

  async function confirmPending() {
    const p = pending;
    setPending(null);
    if (!p) return;
    setBusy(true);
    await p.run();
    setBusy(false);
  }

  if (!user) {
    if (!failed.user) return <p className="muted">Loading…</p>;
    return <LoadFailed retry={() => void loadUser()}>This user could not be loaded.</LoadFailed>;
  }
  const assigned = new Set((roles ?? []).map((r) => r.id));
  const assignable = allRoles.filter((r) => !assigned.has(r.id));
  const locked = inFuture(user.locked_until);

  return (
    <>
      <p className="crumbs"><Link to="/users" go={app.go}>Users</Link></p>
      <header className="page-head">
        <h1 className="title-row">
          <span className="wrap">{user.email}</span>
          <StatusPill status={user.status} />
          {isSelf && <span className="pill">You</span>}
        </h1>
        <p>{user.name || "No name given."}</p>
      </header>

      <section className="panel">
        <h2>Account</h2>
        <dl className="facts facts-grid">
          <div><dt>Email verified</dt><dd>{user.email_verified ? "Yes" : "No"}</dd></div>
          <div><dt>Last sign-in</dt><dd>{user.last_login_at ? when(user.last_login_at) : "Never"}</dd></div>
          <div><dt>Created</dt><dd>{when(user.created_at)}</dd></div>
          <div><dt>Sign-in lockout</dt><dd>{locked ? <span className="pill pill-danger">Locked until {when(user.locked_until)}</span> : "None"}</dd></div>
          <div><dt>User ID</dt><dd><code>{user.id}</code></dd></div>
        </dl>
        <div className="actions-row">
          {user.status === "active" ? (
            <button type="button" className="button button-secondary" disabled={busy} onClick={disable}>Disable</button>
          ) : (
            <button type="button" className="button button-secondary" disabled={busy} onClick={() => void setStatus("active")}>Enable</button>
          )}
          <button type="button" className="button button-secondary" disabled={busy} onClick={() => void unlock()}>Clear lockout</button>
          <button type="button" className="button button-secondary" disabled={busy} onClick={resetMfa}>Turn off two-step sign-in</button>
        </div>
      </section>

      <section className="panel">
        <h2>Roles</h2>
        {roles === null ? <p className="muted">{failed.access ? "The roles could not be loaded." : "Loading…"}</p> : roles.length === 0 ? <Empty>No roles.</Empty> : (
          <ul className="list" aria-label="Assigned roles">
            {roles.map((r) => (
              <li key={r.id}>
                <div className="meta">
                  <Link to={`/roles/${seg(r.id)}`} go={app.go}>{r.name}</Link>
                  {r.description && <span className="small">{r.description}</span>}
                </div>
                <button type="button" className="text-button danger" disabled={busy} onClick={() => remove(r)}>Remove</button>
              </li>
            ))}
          </ul>
        )}
        <form className="inline-form" onSubmit={(e) => void assign(e)}>
          <label className="field">
            <span className="field-label">Assign a role</span>
            <select name="role" defaultValue="">
              <option value="" disabled>Choose a role</option>
              {assignable.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
            </select>
          </label>
          <button type="submit" className="button button-secondary" disabled={busy || assignable.length === 0}>Assign</button>
        </form>
      </section>

      <section className="panel">
        <h2>Effective permissions</h2>
        <p className="muted small section-note">What this user holds through their roles, and which roles grant each. Chabi reads roles live on every check.</p>
        {effective === null ? <p className="muted">{failed.access ? "The permissions could not be loaded." : "Loading…"}</p> : effective.length === 0 ? <Empty>No permissions.</Empty> : (
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>Permission</th><th>Granted by</th></tr></thead>
              <tbody>
                {effective.map((p) => (
                  <tr key={p.permission}>
                    <td className="cell-main">
                      <code>{p.permission}</code>
                      {p.reserved && <span className="pill pill-neutral pill-gap">Built-in</span>}
                    </td>
                    <td data-label="Granted by">
                      <ul className="pills">
                        {p.roles.map((r) => (
                          <li key={r.id}><Link to={`/roles/${seg(r.id)}`} go={app.go} className="pill pill-link">{r.name}</Link></li>
                        ))}
                      </ul>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="panel">
        <div className="panel-head">
          <h2>Sessions</h2>
          <label className="check">
            <input type="checkbox" checked={showEnded} onChange={(e) => setShowEnded(e.target.checked)} />
            <span>Show ended sessions</span>
          </label>
        </div>
        {sessions === null ? <p className="muted">{failed.sessions ? "The sessions could not be loaded." : "Loading…"}</p> : sessions.length === 0 ? <Empty>No sessions.</Empty> : (
          <ul className="list" aria-label="Sessions">
            {sessions.map((s) => (
              <li key={s.id}>
                <div className="meta">
                  <span className="wrap">{s.user_agent || "Unknown device"}</span>
                  <span className="small">
                    {s.ip || "no address"} · started {when(s.created_at)}
                    {s.last_used_at ? ` · last used ${when(s.last_used_at)}` : ""}
                  </span>
                </div>
                {s.revoked_at ? (
                  <span className="pill pill-neutral">Ended {when(s.revoked_at)}</span>
                ) : s.expires_at && !inFuture(s.expires_at) ? (
                  <span className="pill pill-neutral">Expired {when(s.expires_at)}</span>
                ) : (
                  <button type="button" className="text-button danger" onClick={() => void endSession(s)}>End session</button>
                )}
              </li>
            ))}
          </ul>
        )}
      </section>

      {pending && (
        <Confirm title={pending.title} confirmLabel={pending.label} onCancel={() => setPending(null)} onConfirm={() => void confirmPending()}>
          <p>{pending.text}</p>
        </Confirm>
      )}
    </>
  );
}
