"use client";

import { useEffect, useState, type FormEvent } from "react";
import { Icon } from "./Icon";
import { post, say } from "./post";

/** Turns on two-step sign-in: password, then the secret for an authenticator app, then a code from it. */
export function TotpSetup() {
  const [secret, setSecret] = useState<string | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // Until the script has loaded, a form would submit as a plain GET, with the
  // password in the URL. Buttons stay disabled until the handlers are attached.
  const [ready, setReady] = useState(false);
  useEffect(() => setReady(true), []);

  async function begin(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    setBusy(true);
    setError(null);
    const r = await post<{ secret: string }>("/security/totp/begin", { password: form.get("password") });
    setBusy(false);
    if ("error" in r) return setError(r.error);
    setSecret(r.data.secret);
  }

  async function confirm(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    setBusy(true);
    setError(null);
    const r = await post<{ recovery_codes: string[] }>("/security/totp/confirm", { code: form.get("code") });
    setBusy(false);
    if ("error" in r) return setError(r.error);
    setSecret(null);
    setCodes(r.data.recovery_codes);
  }

  if (codes) {
    return (
      <div className="callout-body">
        <p className="alert alert-info" role="status">
          <Icon name="check" />
          <span>Two-step sign-in is on. Keep these recovery codes somewhere safe. Each works once, and they are not shown again.</span>
        </p>
        <ul className="recovery" aria-label="Recovery codes">
          {codes.map((c) => <li key={c}><code>{c}</code></li>)}
        </ul>
        <button type="button" className="button" onClick={() => window.location.reload()}>I have saved them</button>
      </div>
    );
  }

  return (
    <div className="form">
      {secret === null ? (
        <form className="form" onSubmit={begin}>
          <label className="field">
            <span className="field-label">Password</span>
            <input name="password" type="password" autoComplete="current-password" required maxLength={256} />
          </label>
          <button type="submit" className="button" disabled={busy || !ready}>Set up an authenticator app</button>
        </form>
      ) : (
        <form className="form" onSubmit={confirm}>
          <p>Add this key to your authenticator app (enter it by hand, as a time-based key):</p>
          <code className="secret" aria-label="Authenticator secret">{secret}</code>
          <label className="field">
            <span className="field-label">Code from the app</span>
            <input name="code" inputMode="numeric" autoComplete="one-time-code" required maxLength={16} />
          </label>
          <button type="submit" className="button" disabled={busy || !ready}>Turn on two-step sign-in</button>
        </form>
      )}
      {error && (
        <p className="alert alert-error" role="alert">
          <Icon name="alert" />
          <span>{say(error)}</span>
        </p>
      )}
    </div>
  );
}
