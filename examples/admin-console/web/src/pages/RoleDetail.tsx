import { useCallback, useEffect, useState, type FormEvent } from "react";
import { adminRole, call, reservedPermission, seg, type One, type Permission, type Role } from "../api";
import { useApp } from "../context";
import { Link } from "../router";
import { Confirm, Empty, fetchAll, LoadFailed } from "../ui";

export function RoleDetail({ id }: { id: string }) {
  const app = useApp();
  const { fail } = app;
  const base = `/bff/roles/${seg(id)}`;
  const [role, setRole] = useState<Role | null>(null);
  const [etag, setEtag] = useState<string | undefined>(undefined);
  const [all, setAll] = useState<Permission[] | null>(null);
  const [chosen, setChosen] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  // Which first loads failed; the alert region says why.
  const [failed, setFailed] = useState({ role: false, all: false });

  const show = useCallback((r: Role, tag: string | undefined) => {
    setRole(r);
    setEtag(tag);
    setChosen(new Set(r.permissions ?? []));
  }, []);

  const load = useCallback(async () => {
    const r = await call<One<Role>>("GET", base);
    if (!r.ok) {
      setFailed((f) => ({ ...f, role: true }));
      return fail(r.code, r.details);
    }
    setFailed((f) => ({ ...f, role: false }));
    show(r.data.data, r.etag);
  }, [base, fail, show]);

  useEffect(() => {
    void load();
    void fetchAll<Permission>("/bff/permissions").then((r) => {
      if (r.ok) return setAll(r.items);
      setFailed((f) => ({ ...f, all: true }));
      fail(r.code);
    });
  }, [load, fail]);

  // The seeded admin role cannot be renamed or deleted (Chabi refuses it as
  // well); built-in permissions are shown but cannot be ticked or unticked.
  const builtIn = role?.name === adminRole;

  async function rename(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    setBusy(true);
    app.flash({});
    const r = await call<One<Role>>("PATCH", base, {
      name: String(form.get("name") ?? "").trim(),
      description: String(form.get("description") ?? "").trim(),
    }, { ifMatch: etag });
    setBusy(false);
    if (!r.ok) return app.fail(r.code, r.details);
    show(r.data.data, r.etag);
    app.flash({ status: "Role saved." });
  }

  async function savePermissions() {
    if (!role) return;
    setBusy(true);
    app.flash({});
    const r = await call<One<Role>>("PUT", `${base}/permissions`, { permissions: [...chosen].sort() }, { ifMatch: etag });
    setBusy(false);
    if (!r.ok) return app.fail(r.code, r.details);
    show(r.data.data, r.etag);
    app.flash({ status: "Permissions saved. Users with this role get them from their next sign-in or refresh." });
  }

  async function remove() {
    setConfirmDelete(false);
    setBusy(true);
    app.flash({});
    const r = await call("DELETE", base);
    setBusy(false);
    if (!r.ok) return app.fail(r.code, r.details);
    app.go("/roles", { status: "Role deleted." });
  }

  function toggle(name: string, on: boolean) {
    setChosen((old) => {
      const next = new Set(old);
      if (on) next.add(name);
      else next.delete(name);
      return next;
    });
  }

  if (!role) {
    if (!failed.role) return <p className="muted">Loading…</p>;
    return <LoadFailed retry={() => void load()}>This role could not be loaded.</LoadFailed>;
  }

  // Every defined permission, plus any the role holds that the list missed.
  const names = [...new Set([...(all ?? []).map((p) => p.name), ...(role.permissions ?? [])])].sort();
  const describe = new Map((all ?? []).map((p) => [p.name, p.description ?? ""]));
  const saved = new Set(role.permissions ?? []);
  const changed = names.some((n) => saved.has(n) !== chosen.has(n));

  return (
    <>
      <p className="crumbs"><Link to="/roles" go={app.go}>Roles</Link></p>
      <header className="page-head">
        <h1 className="title-row">
          <span className="wrap">{role.name}</span>
          {builtIn && <span className="pill pill-neutral">Built-in</span>}
        </h1>
        <p>{role.description || "No description."}</p>
      </header>

      <section className="panel">
        <h2>Permissions</h2>
        <p className="muted small section-note">Tick the permissions this role grants. Built-in permissions are read-only here.</p>
        {all === null ? <p className="muted">{failed.all ? "The permissions could not be loaded." : "Loading…"}</p> : names.length === 0 ? <Empty>No permissions are defined yet.</Empty> : (
          <fieldset className="checklist">
            <legend className="sr-only">Permissions of {role.name}</legend>
            {names.map((n) => {
              const fixed = reservedPermission(n);
              return (
                <label key={n} className={fixed ? "check check-fixed" : "check"}>
                  <input type="checkbox" checked={chosen.has(n)} disabled={fixed || busy} onChange={(e) => toggle(n, e.target.checked)} />
                  <span>
                    <code>{n}</code>
                    {fixed && <span className="pill pill-neutral pill-gap">Built-in</span>}
                    {describe.get(n) && <span className="check-help">{describe.get(n)}</span>}
                  </span>
                </label>
              );
            })}
          </fieldset>
        )}
        <div className="actions-row">
          <button type="button" className="button" disabled={busy || !changed} onClick={() => void savePermissions()}>Save permissions</button>
          {changed && <button type="button" className="button button-secondary" disabled={busy} onClick={() => setChosen(new Set(saved))}>Undo changes</button>}
        </div>
      </section>

      {builtIn ? (
        <section className="panel">
          <h2>Built-in role</h2>
          <p className="muted">Chabi seeds this role into every tenant. It cannot be renamed or deleted, and it always keeps the chabi:admin permission.</p>
        </section>
      ) : (
        <>
          <section className="panel">
            <h2>Name and description</h2>
            <form className="form form-grid" onSubmit={(e) => void rename(e)} noValidate>
              <label className="field">
                <span className="field-label">Name</span>
                <input name="name" defaultValue={role.name} autoComplete="off" maxLength={100} required />
              </label>
              <label className="field">
                <span className="field-label">Description</span>
                <input name="description" defaultValue={role.description ?? ""} autoComplete="off" maxLength={500} />
              </label>
              <div>
                <button type="submit" className="button button-secondary" disabled={busy}>Save</button>
              </div>
            </form>
          </section>
          <section className="panel">
            <h2>Delete this role</h2>
            <p className="muted section-note">Deleting it removes it from every user who has it.</p>
            <button type="button" className="button button-danger" disabled={busy} onClick={() => setConfirmDelete(true)}>Delete role</button>
          </section>
        </>
      )}

      {confirmDelete && (
        <Confirm title={`Delete the role ${role.name}?`} confirmLabel="Delete role" onCancel={() => setConfirmDelete(false)} onConfirm={() => void remove()}>
          <p>Every user who has this role loses its permissions.</p>
        </Confirm>
      )}
    </>
  );
}
