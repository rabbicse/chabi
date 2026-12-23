"use client";

import { useState, type FormEvent } from "react";
import { call, say } from "@/lib/api";
import { useApp } from "@/lib/context";

export function SignUp() {
  const app = useApp();
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    setBusy(true);
    app.flash({});
    const r = await call<{ status: string }>("POST", "/bff/signup", {
      name: String(form.get("name") ?? ""),
      email: String(form.get("email") ?? ""),
      password: String(form.get("password") ?? ""),
    });
    setBusy(false);
    if (!r.ok) return app.flash({ error: say(r.code, r.details) });
    if (r.data.status === "check_email") {
      return app.go("/signin", { status: "Check your email to finish creating your account." });
    }
    await app.refresh();
    app.go("/dashboard");
  }

  return (
    <div className="auth auth-single">
      <section className="auth-form">
        <header className="page-head">
          <h1>Create an account</h1>
          <p>Your name is optional.</p>
        </header>
        <form className="form" onSubmit={(e) => void submit(e)} noValidate>
          <label className="field">
            <span className="field-label">Name</span>
            <input name="name" autoComplete="name" />
          </label>
          <label className="field">
            <span className="field-label">Email</span>
            <input name="email" type="email" autoComplete="username" placeholder="ada@example.com" />
          </label>
          <label className="field">
            <span className="field-label">Password</span>
            <input name="password" type="password" autoComplete="new-password" />
          </label>
          <button type="submit" className="button button-block" disabled={busy}>Create account</button>
        </form>
      </section>
    </div>
  );
}
