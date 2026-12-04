"use client";

import { useEffect, useState, type FormEvent } from "react";
import { Icon } from "./Icon";
import { credentialError, post, say } from "./post";

/** Adds a security key: password and one code (used up), then the browser asks the key. */
export function KeyAdd() {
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
      const begin = await post<{ registrationId: string; publicKey: PublicKeyCredentialCreationOptionsJSON }>("/security/webauthn/begin", {
        password: form.get("password"),
        code: form.get("code"),
      });
      if ("error" in begin) return setError(begin.error);
      let credential: PublicKeyCredential | null;
      try {
        const options = PublicKeyCredential.parseCreationOptionsFromJSON(begin.data.publicKey);
        credential = (await navigator.credentials.create({ publicKey: options })) as PublicKeyCredential | null;
      } catch (err) {
        return setError(credentialError(err));
      }
      if (!credential) return setError("key_cancelled");
      const done = await post<{ ok: true }>("/security/webauthn/finish", {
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
        <span className="field-label">Name for the key</span>
        <input name="name" required maxLength={64} placeholder="Office key" />
      </label>
      <label className="field">
        <span className="field-label">Password</span>
        <input name="password" type="password" autoComplete="current-password" required maxLength={256} />
      </label>
      <div className="field">
        <label htmlFor="key-code" className="field-label">Code</label>
        <input id="key-code" name="code" autoComplete="one-time-code" required maxLength={64} />
        <span className="field-help">A code from your app or a recovery code. It is used up.</span>
      </div>
      <button type="submit" className="button" disabled={busy || !ready}>
        <Icon name="plus" />
        Add a security key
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
