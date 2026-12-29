"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import { call } from "@/lib/api";
import { useApp } from "@/lib/context";

type Mfa = { enabled: boolean; recovery_codes_left: number };

export function Security() {
  const app = useApp();
  const [mfa, setMfa] = useState<Mfa | null>(null);
  const [secret, setSecret] = useState<string | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [busy, setBusy] = useState(false);
  const { fail, viewer } = app;

  const load = useCallback(async () => {
    const r = await call<Mfa>("GET", "/bff/mfa");
    if (r.ok) setMfa(r.data);
    else fail(r.code, r.details);
  }, [fail]);

  useEffect(() => {
    if (viewer) void load();
  }, [viewer, load]);

  async function begin(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const password = String(new FormData(e.currentTarget).get("password") ?? "");
    setBusy(true);
    app.flash({});
    const r = await call<{ secret: string }>("POST", "/bff/mfa/totp", { password });
    setBusy(false);
    if (!r.ok) return app.fail(r.code, r.details);
    setSecret(r.data.secret);
  }

  async function confirm(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const code = String(new FormData(e.currentTarget).get("code") ?? "");
    setBusy(true);
    app.flash({});
    const r = await call<{ recovery_codes: string[] }>("POST", "/bff/mfa/totp/confirm", { code });
    setBusy(false);
    if (!r.ok) return app.fail(r.code, r.details);
    setSecret(null);
    setCodes(r.data.recovery_codes);
    app.flash({ status: "Two-step sign-in is on. Save these recovery codes now: they are shown once." });
    await load();
  }

  return (
    <>
      <header className="page-head">
        <h1>Security</h1>
        <p>Add a second step to signing in with an authenticator app.</p>
      </header>
      <section className="panel stack">
        {mfa && (
          <p><strong>{mfa.enabled ? "Two-step sign-in is on" : "Two-step sign-in is off"}</strong></p>
        )}
        {mfa?.enabled && <p>Recovery codes left: {mfa.recovery_codes_left}</p>}
        {codes && (
          <ul className="recovery" aria-label="Recovery codes">
            {codes.map((c) => <li key={c}><code>{c}</code></li>)}
          </ul>
        )}
        {mfa && !mfa.enabled && secret === null && (
          <form className="form" onSubmit={(e) => void begin(e)} noValidate>
            <label className="field">
              <span className="field-label">Password</span>
              <input name="password" type="password" autoComplete="current-password" />
            </label>
            <button type="submit" className="button" disabled={busy}>Turn on</button>
          </form>
        )}
        {mfa && !mfa.enabled && secret !== null && (
          <form className="form" onSubmit={(e) => void confirm(e)} noValidate>
            <p>Add this key to your authenticator app (enter it by hand, as a time-based key):</p>
            <code className="secret" aria-label="Authenticator secret">{secret}</code>
            <label className="field">
              <span className="field-label">Code</span>
              <input name="code" inputMode="numeric" autoComplete="one-time-code" />
            </label>
            <button type="submit" className="button" disabled={busy}>Confirm</button>
          </form>
        )}
      </section>
    </>
  );
}
