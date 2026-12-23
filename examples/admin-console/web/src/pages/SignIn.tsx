import { useState, type FormEvent } from "react";
import { call, say } from "../api";
import { useApp } from "../context";

type SignInAnswer = { mfa_required: boolean };

/**
 * Sign-in as a tenant administrator. The backend signs in at Chabi, checks
 * chabi:admin through introspection and answers not_admin otherwise; the
 * tenant comes from Chabi, never from this form.
 */
export function SignIn() {
  const app = useApp();
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    setBusy(true);
    app.flash({});
    const r = await call<SignInAnswer>("POST", "/bff/signin", {
      email: String(form.get("email") ?? ""),
      password: String(form.get("password") ?? ""),
    });
    setBusy(false);
    if (!r.ok) return app.flash({ error: say(r.code, r.details) });
    if (r.data.mfa_required) return app.go("/signin/mfa");
    await app.refresh();
  }

  return (
    <div className="auth auth-single">
      <section className="auth-form">
        <header className="page-head">
          <h1>Sign in</h1>
          <p>For tenant administrators: accounts that hold the chabi-admin role.</p>
        </header>
        <form className="form" onSubmit={(e) => void submit(e)} noValidate>
          <label className="field">
            <span className="field-label">Email</span>
            <input name="email" type="email" autoComplete="username" placeholder="admin@example.com" />
          </label>
          <label className="field">
            <span className="field-label">Password</span>
            <input name="password" type="password" autoComplete="current-password" />
          </label>
          <button type="submit" className="button button-block" disabled={busy}>Sign in</button>
        </form>
      </section>
    </div>
  );
}

/** The second step, for administrators with two-step sign-in on. */
export function Mfa() {
  const app = useApp();
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    setBusy(true);
    app.flash({});
    const r = await call<SignInAnswer>("POST", "/bff/signin/mfa", { code: String(form.get("code") ?? "") });
    setBusy(false);
    if (!r.ok) {
      // An expired step cannot be retried, and not_admin has ended it: start
      // again. (The expired code is matched by its parts, as in say().)
      if (r.code === "not_admin" || (r.code.startsWith("invalid_mfa") && r.code !== "invalid_mfa_code")) return app.go("/signin", { error: say(r.code, r.details) });
      return app.flash({ error: say(r.code, r.details) });
    }
    await app.refresh();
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
            <input name="code" autoComplete="one-time-code" inputMode="text" />
          </label>
          <button type="submit" className="button button-block" disabled={busy}>Continue</button>
        </form>
      </section>
    </div>
  );
}
