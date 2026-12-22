import { useState, type FormEvent } from "react";
import { adminRole, call, seg, type One, type Role } from "../api";
import { useApp } from "../context";
import { Link } from "../router";
import { Empty, LoadMore, useList } from "../ui";

export function Roles() {
  const app = useApp();
  const list = useList<Role>("/bff/roles");
  const [busy, setBusy] = useState(false);

  async function create(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    setBusy(true);
    app.flash({});
    const description = String(form.get("description") ?? "").trim();
    const r = await call<One<Role>>("POST", "/bff/roles", {
      name: String(form.get("name") ?? "").trim(),
      ...(description ? { description } : {}),
    });
    setBusy(false);
    if (!r.ok) return app.fail(r.code, r.details);
    app.go(`/roles/${seg(r.data.data.id)}`, { status: "Role created. Choose its permissions below." });
  }

  return (
    <>
      <header className="page-head">
        <h1>Roles</h1>
        <p>A role is a named set of permissions. Users get permissions only through their roles.</p>
      </header>

      <section className="panel">
        {list.items === null ? <p className="muted">Loading…</p> : list.items.length === 0 ? <Empty>No roles yet.</Empty> : (
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>Name</th><th>Description</th><th className="num">Permissions</th></tr></thead>
              <tbody>
                {list.items.map((r) => (
                  <tr key={r.id}>
                    <td className="cell-main">
                      <Link to={`/roles/${seg(r.id)}`} go={app.go}>{r.name}</Link>
                      {r.name === adminRole && <span className="pill pill-neutral pill-gap">Built-in</span>}
                    </td>
                    <td data-label="Description">{r.description ?? ""}</td>
                    <td data-label="Permissions" className="num">{(r.permissions ?? []).length}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <LoadMore more={list.more} busy={list.busy} onClick={list.loadMore} />
      </section>

      <section className="panel">
        <h2>Create a role</h2>
        <form className="form form-grid" onSubmit={(e) => void create(e)} noValidate>
          <label className="field">
            <span className="field-label">Name</span>
            <input name="name" autoComplete="off" placeholder="editor" maxLength={100} required />
            <span className="field-help">Letters, digits and : _ . - only.</span>
          </label>
          <label className="field">
            <span className="field-label">Description <span className="optional">(optional)</span></span>
            <input name="description" autoComplete="off" maxLength={500} />
          </label>
          <div>
            <button type="submit" className="button" disabled={busy}>Create role</button>
          </div>
        </form>
      </section>
    </>
  );
}
