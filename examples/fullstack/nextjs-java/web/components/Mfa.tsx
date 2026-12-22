"use client";

import { useState, type FormEvent } from "react";
import { call, say } from "@/lib/api";
import { useApp } from "@/lib/context";

export function Mfa() {
  const app = useApp();
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    setBusy(true);
    app.flash({});
    const r = await call("POST", "/bff/signin/mfa", { code: String(form.get("code") ?? "") });
    setBusy(false);
    if (!r.ok) return app.flash({ error: say(r.code, r.details) });
    await app.refresh();
    app.go("/dashboard");
  }

  return (
    <div className="auth auth-single">
      <section className="auth-form">
        <header className="page-head">
          <h1>Two-step sign-in</h1>
          <p>Enter the code from your authenticator app, or one of your recovery codes.</p>
        </header>
        <form className="form" onSubmit={(e) => void submit(e)} noValidate>
          <label className="field">
            <span className="field-label">Code</span>
            <input name="code" autoComplete="one-time-code" />
          </label>
          <button type="submit" className="button button-block" disabled={busy}>Sign in</button>
        </form>
      </section>
    </div>
  );
}
