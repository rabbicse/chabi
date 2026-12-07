"use client";

import { useEffect, useState } from "react";
import { Icon } from "./Icon";
import { bffTransport } from "./opaque-transport";
import { say } from "./post";

/**
 * Sign in with OPAQUE (experimental, not independently reviewed). The script
 * proves it knows the password without sending it: only protocol messages go
 * to this app's server, which adds the client secret and seals the tokens.
 */
export function OpaqueSignIn({ next }: { next: string }) {
  const [busy, setBusy] = useState(false);
  // Until the script has loaded, a form would submit as a plain GET, with the
  // password in the URL. The button stays disabled until the handler is attached.
  const [ready, setReady] = useState(false);
  useEffect(() => setReady(true), []);
  const [error, setError] = useState<string | null>(null);

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const email = String(form.get("email") ?? "");
    const password = String(form.get("password") ?? "");
    setBusy(true);
    setError(null);
    // After a navigation starts the button stays disabled, so the page cannot
    // submit a second sign-in while it changes.
    let leaving = false;
    try {
      const { signIn } = await import("@chabi/opaque");
      const result = await signIn(bffTransport({ next }), { email, password });
      const redirect = result.redirect;
      if (typeof redirect === "string" && /^\/(?![/\\])/.test(redirect)) {
        leaving = true;
        window.location.assign(redirect);
      } else setError("unexpected");
    } catch (err) {
      setError(err instanceof Error && "code" in err && typeof err.code === "string" ? err.code : "unexpected");
    } finally {
      if (!leaving) setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} method="post" className="form">
      <label className="field">
        <span className="field-label">Email</span>
        <input name="email" type="email" autoComplete="username" required maxLength={254} placeholder="ada@example.com" />
      </label>
      <label className="field">
        <span className="field-label">Password</span>
        <input name="password" type="password" autoComplete="current-password" required maxLength={256} />
      </label>
      <button type="submit" className="button button-block" disabled={busy || !ready}>Sign in</button>
      {error && (
        <p className="alert alert-error" role="alert">
          <Icon name="alert" />
          <span>{say(error)}</span>
        </p>
      )}
    </form>
  );
}
