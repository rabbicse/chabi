import { useCallback, useEffect, useState, type FormEvent } from "react";
import { call, lines, seg, when, type Application, type One } from "../api";
import { rotateSecret } from "../commands";
import { useApp } from "../context";
import { Link } from "../router";
import { Cli, LoadFailed, StatusPill } from "../ui";

export function ApplicationDetail({ id }: { id: string }) {
  const app = useApp();
  const { fail } = app;
  const base = `/bff/applications/${seg(id)}`;
  const [item, setItem] = useState<Application | null>(null);
  const [etag, setEtag] = useState<string | undefined>(undefined);
  const [busy, setBusy] = useState(false);
  // Bumped after a save so the form's default values are read again.
  const [version, setVersion] = useState(0);
  const [failed, setFailed] = useState(false);

  const load = useCallback(async () => {
    const r = await call<One<Application>>("GET", base);
    setFailed(!r.ok);
    if (!r.ok) return fail(r.code, r.details);
    setItem(r.data.data);
    setEtag(r.etag);
  }, [base, fail]);

  useEffect(() => {
    void load();
  }, [load]);

  async function save(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    setBusy(true);
    app.flash({});
    const r = await call<One<Application>>("PATCH", base, {
      name: String(form.get("name") ?? "").trim(),
      redirect_uris: lines(String(form.get("redirect_uris") ?? "")),
      allowed_origins: lines(String(form.get("allowed_origins") ?? "")),
      status: form.get("status") === "disabled" ? "disabled" : "active",
      track_devices: form.get("track_devices") === "on",
    }, { ifMatch: etag });
    setBusy(false);
    if (!r.ok) return app.fail(r.code, r.details);
    setItem(r.data.data);
    setEtag(r.etag);
    setVersion((v) => v + 1);
    app.flash({ status: "Application saved." });
  }

  if (!item) {
    if (!failed) return <p className="muted">Loading…</p>;
    return <LoadFailed retry={() => void load()}>This application could not be loaded.</LoadFailed>;
  }
  // The application the console signs in with is read-only here (the backend
  // refuses changes to it as well), so an administrator cannot break their
  // own sign-in.
  const own = app.viewer !== null && item.client_id === app.viewer.console_client_id;

  return (
    <>
      <p className="crumbs"><Link to="/applications" go={app.go}>Applications</Link></p>
      <header className="page-head">
        <h1 className="title-row">
          <span className="wrap">{item.name}</span>
          <StatusPill status={item.status} />
          {own && <span className="pill">used by this console</span>}
        </h1>
        <p>{item.type === "public" ? "Public application: signs in with PKCE, no secret." : "Confidential application: a server with a client secret."}</p>
      </header>

      <section className="panel">
        <h2>Details</h2>
        <dl className="facts facts-grid">
          <div><dt>Client ID</dt><dd><code className="wrap">{item.client_id}</code></dd></div>
          <div><dt>Application ID</dt><dd><code className="wrap">{item.id}</code></dd></div>
          <div><dt>Created</dt><dd>{when(item.created_at)}</dd></div>
          <div><dt>Updated</dt><dd>{when(item.updated_at)}</dd></div>
          {own && (
            <>
              <div><dt>Redirect URIs</dt><dd>{(item.redirect_uris ?? []).join(", ") || "None"}</dd></div>
              <div><dt>Allowed origins</dt><dd>{(item.allowed_origins ?? []).join(", ") || "None"}</dd></div>
              <div><dt>Known devices</dt><dd>{item.track_devices ? "On" : "Off"}</dd></div>
            </>
          )}
        </dl>
        {own && (
          <p className="muted small note-top">This console signs in with this application, so it is read-only here. Change it from a terminal if you need to.</p>
        )}
      </section>

      {!own && (
        <section className="panel">
          <h2>Settings</h2>
          <form key={version} className="form form-grid" onSubmit={(e) => void save(e)} noValidate>
            <label className="field">
              <span className="field-label">Name</span>
              <input name="name" defaultValue={item.name} autoComplete="off" maxLength={200} required />
            </label>
            <label className="field">
              <span className="field-label">Redirect URIs</span>
              <textarea name="redirect_uris" defaultValue={(item.redirect_uris ?? []).join("\n")} />
              <span className="field-help">One per line. Absolute, matched exactly; no wildcards or fragments.</span>
            </label>
            <label className="field">
              <span className="field-label">Allowed origins</span>
              <textarea name="allowed_origins" defaultValue={(item.allowed_origins ?? []).join("\n")} />
              <span className="field-help">One per line, such as https://app.example.com.</span>
            </label>
            <label className="field">
              <span className="field-label">Status</span>
              <select name="status" defaultValue={item.status ?? "active"}>
                <option value="active">Active</option>
                <option value="disabled">Disabled</option>
              </select>
            </label>
            <label className="check">
              <input name="track_devices" type="checkbox" defaultChecked={item.track_devices ?? false} />
              <span>Track known devices for this application&apos;s sign-ins</span>
            </label>
            <div>
              <button type="submit" className="button" disabled={busy}>Save</button>
            </div>
          </form>
        </section>
      )}

      {item.type === "confidential" && (
        <Cli title="Rotate the client secret" command={rotateSecret}>
          <p>A new secret is shown once, so it never passes through this console. Run this from a terminal; the old secret stops working at once, so update the application&apos;s server settings straight away.</p>
        </Cli>
      )}
    </>
  );
}
