import { useState, type FormEvent } from "react";
import { call, seg, when, withQuery, type One, type User } from "../api";
import { useApp } from "../context";
import { Link } from "../router";
import { Empty, LoadMore, StatusPill, useList } from "../ui";

export function Users() {
  const app = useApp();
  const [filter, setFilter] = useState({ email: "", status: "" });
  const list = useList<User>(withQuery("/bff/users", filter));
  const [busy, setBusy] = useState(false);

  function search(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    app.flash({});
    setFilter({ email: String(form.get("email") ?? "").trim(), status: String(form.get("status") ?? "") });
  }

  async function create(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const formEl = e.currentTarget;
    const form = new FormData(formEl);
    setBusy(true);
    app.flash({});
    const name = String(form.get("name") ?? "").trim();
    const r = await call<One<User>>("POST", "/bff/users", {
      email: String(form.get("email") ?? "").trim(),
      password: String(form.get("password") ?? ""),
      ...(name ? { name } : {}),
      email_verified: form.get("email_verified") === "on",
    });
    setBusy(false);
    if (!r.ok) return app.fail(r.code, r.details);
    formEl.reset();
    app.go(`/users/${seg(r.data.data.id)}`, { status: "User created." });
  }

  return (
    <>
      <header className="page-head">
        <h1>Users</h1>
        <p>Everyone who can sign in to this tenant. Open a user to change their status, roles and sessions.</p>
      </header>

      <section className="panel">
        <form className="filters" onSubmit={search} role="search" aria-label="Find users">
          <label className="field">
            <span className="field-label">Email contains</span>
            <input name="email" type="search" defaultValue={filter.email} />
          </label>
          <label className="field">
            <span className="field-label">Status</span>
            <select name="status" defaultValue={filter.status}>
              <option value="">Any</option>
              <option value="active">Active</option>
              <option value="disabled">Disabled</option>
            </select>
          </label>
          <button type="submit" className="button button-secondary">Search</button>
        </form>

        {list.items === null ? (
          <p className="muted">Loading…</p>
        ) : list.items.length === 0 ? (
          <Empty>No users match.</Empty>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr><th>Email</th><th>Name</th><th>Status</th><th>Last sign-in</th></tr>
              </thead>
              <tbody>
                {list.items.map((u) => (
                  <tr key={u.id}>
                    <td className="cell-main"><Link to={`/users/${seg(u.id)}`} go={app.go}>{u.email}</Link></td>
                    <td data-label="Name">{u.name ?? ""}</td>
                    <td data-label="Status"><StatusPill status={u.status} /></td>
                    <td data-label="Last sign-in">{u.last_login_at ? when(u.last_login_at) : "Never"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <LoadMore more={list.more} busy={list.busy} onClick={list.loadMore} />
      </section>

      <section className="panel">
        <h2>Create a user</h2>
        <form className="form form-grid" onSubmit={(e) => void create(e)} noValidate>
          <label className="field">
            <span className="field-label">Email</span>
            <input name="email" type="email" autoComplete="off" required />
          </label>
          <label className="field">
            <span className="field-label">Name <span className="optional">(optional)</span></span>
            <input name="name" autoComplete="off" maxLength={200} />
          </label>
          <label className="field">
            <span className="field-label">Initial password</span>
            <input name="password" type="password" autoComplete="new-password" required />
            <span className="field-help">Sent to Chabi once and never stored by the console. Share it with the user another way.</span>
          </label>
          <label className="check">
            <input name="email_verified" type="checkbox" />
            <span>The email address is verified</span>
          </label>
          <div>
            <button type="submit" className="button" disabled={busy}>Create user</button>
          </div>
        </form>
      </section>
    </>
  );
}
