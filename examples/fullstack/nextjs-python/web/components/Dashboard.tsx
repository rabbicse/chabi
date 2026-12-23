"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import { call, has, type Note } from "@/lib/api";
import { useApp } from "@/lib/context";
import { Icon } from "@/components/Icon";

function when(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : `${d.toLocaleString("en-GB", { timeZone: "UTC" })} UTC`;
}

export function Dashboard() {
  const app = useApp();
  const me = app.viewer;
  const [notes, setNotes] = useState<Note[] | null>(null);
  const [busy, setBusy] = useState(false);
  const canRead = has(me?.permissions, "notes:read");
  const canWrite = has(me?.permissions, "notes:write");
  const { fail, flash } = app;

  const load = useCallback(async () => {
    const r = await call<{ items: Note[] }>("GET", "/bff/notes");
    if (r.ok) setNotes(r.data.items);
    else fail(r.code, r.details);
  }, [fail]);

  useEffect(() => {
    if (!me) return;
    if (canRead) void load();
    else flash({ error: "No role yet: you cannot read notes." });
  }, [me, canRead, load, flash]);

  if (!me) return null;

  async function add(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    const text = String(new FormData(form).get("text") ?? "");
    setBusy(true);
    app.flash({});
    const r = await call("POST", "/bff/notes", { text });
    setBusy(false);
    if (!r.ok) return app.fail(r.code, r.details);
    form.reset();
    await load();
  }

  async function remove(id: string) {
    app.flash({});
    const r = await call("DELETE", `/bff/notes/${encodeURIComponent(id)}`);
    if (!r.ok) return app.fail(r.code, r.details);
    await load();
  }

  return (
    <>
      <header className="page-head">
        <h1>Notes</h1>
        <p>Your notes, and what your account is allowed to do with them.</p>
      </header>
      <div className="dash">
        <section className="panel stack" aria-labelledby="list-heading">
          <div className="panel-head">
            <h2 id="list-heading">Shared list</h2>
            {notes && <span className="count">{notes.length} {notes.length === 1 ? "note" : "notes"}</span>}
          </div>
          {canWrite && (
            <form className="composer" onSubmit={(e) => void add(e)} noValidate>
              <label className="sr-only" htmlFor="note-text">New note</label>
              <textarea id="note-text" name="text" rows={2} placeholder="Write a note…" />
              <div className="composer-foot">
                <span className="small muted">Up to 500 characters.</span>
                <button type="submit" className="button button-small" disabled={busy}>Add note</button>
              </div>
            </form>
          )}
          {canRead && (
            <>
              <ul className="notes" aria-label="Notes">
                {(notes ?? []).map((n) => (
                  <li key={n.id} className="note">
                    <div>
                      <div className="note-meta">
                        <span className="note-author">{n.author}</span>
                        <time dateTime={n.created_at}>{when(n.created_at)}</time>
                      </div>
                      {/* React escapes text: a note containing markup is shown as text. */}
                      <p className="note-text">{n.text}</p>
                    </div>
                    {n.can_delete && (
                      <button type="button" className="text-button danger" onClick={() => void remove(n.id)}>
                        <Icon name="trash" />
                        Delete
                      </button>
                    )}
                  </li>
                ))}
              </ul>
              {notes && notes.length === 0 && <p className="empty">Nothing here yet.</p>}
            </>
          )}
        </section>

        <aside className="panel access" aria-labelledby="access-heading">
          <h2 id="access-heading">Your access</h2>
          <dl className="facts">
            <div><dt>Name</dt><dd>{me.name || "none"}</dd></div>
            <div><dt>Email</dt><dd>{me.email}</dd></div>
            <div>
              <dt>Roles</dt>
              <dd>
                <ul className="pills" aria-label="Roles">
                  {me.roles.map((r) => <li key={r} className="pill">{r}</li>)}
                </ul>
                {me.roles.length === 0 && <span className="muted">none yet</span>}
              </dd>
            </div>
            <div>
              <dt>Permissions</dt>
              <dd>
                <ul className="pills" aria-label="Permissions">
                  {me.permissions.map((p) => <li key={p} className="pill">{p}</li>)}
                </ul>
                {me.permissions.length === 0 && <span className="muted">none yet</span>}
              </dd>
            </div>
          </dl>
        </aside>
      </div>
    </>
  );
}
