import { useState, type FormEvent } from "react";
import { call, lines, seg, type Application, type One } from "../api";
import { createConfidentialApp } from "../commands";
import { useApp } from "../context";
import { Link } from "../router";
import { Cli, Empty, LoadMore, StatusPill, useList } from "../ui";

export function Applications() {
  const app = useApp();
  const list = useList<Application>("/bff/applications");
  const [busy, setBusy] = useState(false);
  const consoleClient = app.viewer?.console_client_id;

  // The console creates public (PKCE) applications only: they have no secret.
  async function create(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    setBusy(true);
    app.flash({});
    const r = await call<One<Application>>("POST", "/bff/applications", {
      name: String(form.get("name") ?? "").trim(),
      type: "public",
      redirect_uris: lines(String(form.get("redirect_uris") ?? "")),
      allowed_origins: lines(String(form.get("allowed_origins") ?? "")),
    });
    setBusy(false);
    if (!r.ok) return app.fail(r.code, r.details);
    app.go(`/applications/${seg(r.data.data.id)}`, { status: "Application created." });
  }

  return (
    <>
      <header className="page-head">
        <h1>Applications</h1>
        <p>The apps that sign users in to this tenant.</p>
      </header>

      <section className="panel">
        {list.items === null ? <p className="muted">Loading…</p> : list.items.length === 0 ? <Empty>No applications.</Empty> : (
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>Name</th><th>Type</th><th>Client ID</th><th>Status</th></tr></thead>
              <tbody>
                {list.items.map((a) => (
                  <tr key={a.id}>
                    <td className="cell-main">
                      <Link to={`/applications/${seg(a.id)}`} go={app.go}>{a.name}</Link>
                      {a.client_id === consoleClient && <span className="pill pill-gap">used by this console</span>}
                    </td>
                    <td data-label="Type">{a.type === "public" ? "Public" : "Confidential"}</td>
                    <td data-label="Client ID"><code className="wrap">{a.client_id}</code></td>
                    <td data-label="Status"><StatusPill status={a.status} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <LoadMore more={list.more} busy={list.busy} onClick={list.loadMore} />
      </section>

      <section className="panel">
        <h2>Create a public application</h2>
        <p className="muted small section-note">For browser and mobile apps that sign in with PKCE. They have no secret, and must list the origins they are served from.</p>
        <form className="form form-grid" onSubmit={(e) => void create(e)} noValidate>
          <label className="field">
            <span className="field-label">Name</span>
            <input name="name" autoComplete="off" maxLength={200} required />
          </label>
          <label className="field">
            <span className="field-label">Redirect URIs</span>
            <textarea name="redirect_uris" placeholder="https://app.example.com/callback" />
            <span className="field-help">One per line. Absolute, matched exactly; no wildcards or fragments.</span>
          </label>
          <label className="field">
            <span className="field-label">Allowed origins</span>
            <textarea name="allowed_origins" placeholder="https://app.example.com" />
            <span className="field-help">One per line.</span>
          </label>
          <div>
            <button type="submit" className="button" disabled={busy}>Create application</button>
          </div>
        </form>
      </section>

      <Cli title="Create a confidential application" command={createConfidentialApp}>
        <p>Server applications are confidential: Chabi gives them a client secret, once. Secrets never reach this console, so create these from a terminal. The answer holds the secret; store it in that application&apos;s server settings.</p>
      </Cli>
    </>
  );
}
