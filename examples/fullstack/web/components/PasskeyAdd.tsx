"use client";

import { useEffect, useState, type FormEvent } from "react";
import { Icon } from "./Icon";
import { post, say } from "./post";

/**
 * Adds a passkey: the password (and one code, which is used up, when two-step
 * sign-in is on), then the browser asks the authenticator to create it.
 */
export function PasskeyAdd({ needsCode }: { needsCode: boolean }) {
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // Until the script has loaded, a form would submit as a plain GET, with the
  // password in the URL. Buttons stay disabled until the handlers are attached.
  const [ready, setReady] = useState(false);
  useEffect(() => setReady(true), []);

  async function add(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    setBusy(true);
    setError(null);
    try {
      const begin = await post<{ registrationId: string; publicKey: PublicKeyCredentialCreationOptionsJSON }>("/security/passkeys/begin", {
        password: form.get("password"),
        code: form.get("code") ?? "",
      });
      if ("error" in begin) return setError(begin.error);
      let credential: PublicKeyCredential | null;
      try {
        const options = PublicKeyCredential.parseCreationOptionsFromJSON(begin.data.publicKey);
        credential = (await navigator.credentials.create({ publicKey: options })) as PublicKeyCredential | null;
      } catch (err) {
        return setError(err instanceof DOMException && err.name === "NotAllowedError" ? "passkey_cancelled" : "passkey_unsupported");
      }
      if (!credential) return setError("passkey_cancelled");
      const done = await post<{ ok: true }>("/security/passkeys/finish", {
        registrationId: begin.data.registrationId,
        name: form.get("name"),
        credential: credential.toJSON(),
      });
      if ("error" in done) return setError(done.error);
      window.location.reload();
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="form" onSubmit={add}>
      <label className="field">
        <span className="field-label">Name for the passkey</span>
        <input name="name" required maxLength={64} placeholder="Laptop" />
      </label>
      <label className="field">
        <span className="field-label">Password for adding a passkey</span>
        <input name="password" type="password" autoComplete="current-password" required maxLength={256} />
      </label>
      {needsCode && (
        <div className="field">
          <label htmlFor="passkey-code" className="field-label">Code for adding a passkey</label>
          <input id="passkey-code" name="code" autoComplete="one-time-code" required maxLength={64} />
          <span className="field-help">A code from your app or a recovery code. It is used up.</span>
        </div>
      )}
      <button type="submit" className="button" disabled={busy || !ready}>
        <Icon name="plus" />
        Add a passkey
      </button>
      {error && (
        <p className="alert alert-error" role="alert">
          <Icon name="alert" />
          <span>{say(error)}</span>
        </p>
      )}
    </form>
  );
}
