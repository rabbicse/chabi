"use client";

import { useState, type FormEvent } from "react";
import { call, say } from "@/lib/api";
import { useApp } from "@/lib/context";
import Link from "next/link";

export function SignIn() {
  const app = useApp();
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    setBusy(true);
    app.flash({});
    const r = await call<{ status: string }>("POST", "/bff/signin", {
      email: String(form.get("email") ?? ""),
      password: String(form.get("password") ?? ""),
    });
    setBusy(false);
    if (!r.ok) return app.flash({ error: say(r.code, r.details) });
    if (r.data.status === "mfa_required") return app.go("/signin/mfa");
    await app.refresh();
    app.go("/dashboard");
  }

  return (
    <div className="auth auth-single">
      <section className="auth-form">
        <header className="page-head">
          <h1>Sign in</h1>
          <p>Welcome back. Use the email and password you registered with.</p>
        </header>
        <form className="form" onSubmit={(e) => void submit(e)} noValidate>
          <label className="field">
            <span className="field-label">Email</span>
            <input name="email" type="email" autoComplete="username" placeholder="ada@example.com" />
          </label>
          <label className="field">
            <span className="field-label">Password</span>
            <input name="password" type="password" autoComplete="current-password" />
          </label>
          <button type="submit" className="button button-block" disabled={busy}>Sign in</button>
        </form>
        <p className="auth-switch">
          New here? <Link href="/signup">Create account</Link>
        </p>
      </section>
    </div>
  );
}
