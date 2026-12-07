"use client";

import { useEffect, useState } from "react";
import { Icon } from "./Icon";
import { bffTransport } from "./opaque-transport";
import { say } from "./post";

/**
 * Sign up with OPAQUE (experimental, not independently reviewed), then sign in
 * the same way, as /auth/signup does. Chabi never sees the password, so it
 * cannot check it: this example refuses a password under 8 characters or equal
 * to the email, and nothing more (no breached-password list, because the
 * password must not leave the device and this app loads nothing from other sites).
 */
export function OpaqueSignUp() {
  const [busy, setBusy] = useState(false);
  const [ready, setReady] = useState(false);
  useEffect(() => setReady(true), []);
  const [error, setError] = useState<string | null>(null);

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const name = String(form.get("name") ?? "");
    const email = String(form.get("email") ?? "");
    const password = String(form.get("password") ?? "");
    setError(null);
    if (password.length < 8 || password.toLowerCase() === email.trim().toLowerCase()) return setError("opaque_weak_password");
    setBusy(true);
    // After a navigation starts the button stays disabled, so the page cannot
    // submit a second sign-up while it changes.
    let leaving = false;
    try {
      const { signUp, signIn } = await import("@chabi/opaque");
      const t = bffTransport();
      try {
        await signUp(t, { email, password, name });
      } catch (err) {
        return setError(codeOf(err));
      }
      try {
        const result = await signIn(t, { email, password });
        const redirect = result.redirect;
        if (typeof redirect === "string" && /^\/(?![/\\])/.test(redirect)) {
          leaving = true;
          window.location.assign(redirect);
        } else setError("unexpected");
      } catch (err) {
        // When Chabi requires email verification, signing up an address that
        // already has an account succeeds without creating anything, so the
        // sign-in fails. Every such case gets the same answer.
        const code = codeOf(err);
        if (code === "invalid_credentials" || code === "email_not_verified") {
          leaving = true;
          window.location.assign("/signin/opaque?notice=check_email");
        } else setError(code);
      }
    } finally {
      if (!leaving) setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} method="post" className="form">
      <label className="field">
        <span className="field-label">Name <span className="optional">(optional)</span></span>
        <input name="name" autoComplete="name" maxLength={200} placeholder="Ada Lovelace" />
      </label>
      <label className="field">
        <span className="field-label">Email</span>
        <input name="email" type="email" autoComplete="email" required maxLength={254} placeholder="ada@example.com" />
      </label>
      <label className="field">
        <span className="field-label">Password</span>
        <input name="password" type="password" autoComplete="new-password" required minLength={8} maxLength={256} aria-describedby="pw-help" />
      </label>
      <p id="pw-help" className="field-help">
        At least 8 characters and not your email address. Chabi never sees this password, so it cannot check it against
        breach lists: a long phrase works best.
      </p>
      <button type="submit" className="button button-block" disabled={busy || !ready}>Create account</button>
      {error && (
        <p className="alert alert-error" role="alert">
          <Icon name="alert" />
          <span>{say(error)}</span>
        </p>
      )}
    </form>
  );
}

function codeOf(err: unknown): string {
  return err instanceof Error && "code" in err && typeof err.code === "string" ? err.code : "unexpected";
}
