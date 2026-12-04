"use client";

import { useEffect, useState } from "react";
import { Icon } from "./Icon";
import { credentialError, post, say } from "./post";

/**
 * The security-key button of the second sign-in step. The page's script sees
 * only the key's options and its answer: the mfa_token stays in a sealed
 * cookie, and the server adds it and the client secret before calling Chabi.
 */
export function KeySignIn() {
  const [busy, setBusy] = useState(false);
  // Until the script has loaded, a form would submit as a plain GET, with the
  // password in the URL. Buttons stay disabled until the handlers are attached.
  const [ready, setReady] = useState(false);
  useEffect(() => setReady(true), []);
  const [error, setError] = useState<string | null>(null);

  async function run() {
    setBusy(true);
    setError(null);
    try {
      const start = await post<{ challengeId: string; publicKey: PublicKeyCredentialRequestOptionsJSON }>("/auth/mfa/webauthn/start");
      if ("error" in start) return setError(start.error);
      let credential: PublicKeyCredential | null;
      try {
        const options = PublicKeyCredential.parseRequestOptionsFromJSON(start.data.publicKey);
        credential = (await navigator.credentials.get({ publicKey: options })) as PublicKeyCredential | null;
      } catch (err) {
        return setError(credentialError(err));
      }
      if (!credential) return setError("key_cancelled");
      const done = await post<{ next: string }>("/auth/mfa/webauthn/finish", {
        challengeId: start.data.challengeId,
        credential: credential.toJSON(),
      });
      if ("error" in done) return setError(done.error);
      window.location.assign(done.data.next);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="form">
      <button type="button" className="button button-secondary button-block" onClick={run} disabled={busy || !ready}>
        <Icon name="lock" />
        Use a security key
      </button>
      {error && (
        <p className="alert alert-error" role="alert">
          <Icon name="alert" />
          <span>{say(error)}</span>
        </p>
      )}
    </div>
  );
}
