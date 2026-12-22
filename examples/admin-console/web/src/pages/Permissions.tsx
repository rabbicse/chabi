import { useState, type FormEvent } from "react";
import { call, reservedPermission, seg, type Permission } from "../api";
import { useApp } from "../context";
import { Confirm, Empty, LoadMore, useList } from "../ui";

// Permissions can be created and deleted. Chabi has no rename for them.
export function Permissions() {
  const app = useApp();
  const list = useList<Permission>("/bff/permissions");
  const [busy, setBusy] = useState(false);
  const [toDelete, setToDelete] = useState<Permission | null>(null);

  async function create(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const formEl = e.currentTarget;
    const form = new FormData(formEl);
    setBusy(true);
    app.flash({});
    const description = String(form.get("description") ?? "").trim();
    const r = await call("POST", "/bff/permissions", {
      name: String(form.get("name") ?? "").trim(),
      ...(description ? { description } : {}),
    });
    setBusy(false);
    if (!r.ok) return app.fail(r.code, r.details);
    formEl.reset();
    app.flash({ status: "Permission created. Add it to a role to grant it." });
    await list.reload();
  }

  async function remove() {
    const p = toDelete;
    setToDelete(null);
    if (!p) return;
    setBusy(true);
    app.flash({});
    const r = await call("DELETE", `/bff/permissions/${seg(p.id)}`);
    setBusy(false);
    if (!r.ok) return app.fail(r.code, r.details);
    app.flash({ status: `Permission ${p.name} deleted.` });
    await list.reload();
  }

  return (
    <>
      <header className="page-head">
        <h1>Permissions</h1>
        <p>Names your applications check, such as orders:read. Built-in chabi: permissions are read-only.</p>
      </header>

      <section className="panel">
        {list.items === null ? <p className="muted">Loading…</p> : list.items.length === 0 ? <Empty>No permissions yet.</Empty> : (
          <ul className="list" aria-label="Permissions">
            {list.items.map((p) => (
              <li key={p.id}>
                <div className="meta">
                  <span>
                    <code>{p.name}</code>
                    {reservedPermission(p.name) && <span className="pill pill-neutral pill-gap">Built-in</span>}
                  </span>
                  {p.description && <span className="small">{p.description}</span>}
                </div>
                {!reservedPermission(p.name) && (
                  <button type="button" className="text-button danger" disabled={busy} onClick={() => setToDelete(p)}>Delete</button>
                )}
              </li>
            ))}
          </ul>
        )}
        <LoadMore more={list.more} busy={list.busy} onClick={list.loadMore} />
      </section>

      <section className="panel">
        <h2>Create a permission</h2>
        <form className="form form-grid" onSubmit={(e) => void create(e)} noValidate>
          <label className="field">
            <span className="field-label">Name</span>
            <input name="name" autoComplete="off" placeholder="orders:read" maxLength={100} required />
            <span className="field-help">Letters, digits and : _ . - only. The chabi: prefix is reserved.</span>
          </label>
          <label className="field">
            <span className="field-label">Description <span className="optional">(optional)</span></span>
            <input name="description" autoComplete="off" maxLength={500} />
          </label>
          <div>
            <button type="submit" className="button" disabled={busy}>Create permission</button>
          </div>
        </form>
      </section>

      {toDelete && (
        <Confirm title={`Delete the permission ${toDelete.name}?`} confirmLabel="Delete permission" onCancel={() => setToDelete(null)} onConfirm={() => void remove()}>
          <p>It is taken out of every role that grants it.</p>
        </Confirm>
      )}
    </>
  );
}
