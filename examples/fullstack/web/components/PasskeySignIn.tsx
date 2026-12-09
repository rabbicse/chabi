"use client";

import { useEffect, useRef, useState } from "react";
import { Icon } from "./Icon";
import { post, say } from "./post";

type Start = { challengeId: string; publicKey: PublicKeyCredentialRequestOptionsJSON };

/**
 * Sign in with a passkey (new, not independently reviewed). The page's script
 * sees only the options for navigator.credentials.get and the passkey's
 * answer: the server adds the client secret, seals the tokens into the session
 * cookie and answers {next}. No email or password is typed.
 *
 * Where the browser can offer passkeys in the email field's autofill list
 * (autocomplete="username webauthn" on that field), a conditional request is
 * started on load. The button starts a normal one and cancels the conditional
 * one first.
 */
export function PasskeySignIn({ next }: { next: string }) {
  const [busy, setBusy] = useState(false);
  // Until the script has loaded, a click would do nothing: the button stays
  // disabled until the handler is attached.
  const [ready, setReady] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const conditional = useRef<{ abort: AbortController; done: Promise<void> } | null>(null);

  async function ask(mediation: "conditional" | "optional", signal?: AbortSignal): Promise<void> {
    const start = await post<Start>("/auth/passkey/start");
    if ("error" in start) return setError(start.error);
    let credential: PublicKeyCredential | null;
    try {
      const options = PublicKeyCredential.parseRequestOptionsFromJSON(start.data.publicKey);
      credential = (await navigator.credentials.get({ publicKey: options, mediation, signal })) as PublicKeyCredential | null;
    } catch (err) {
      if (signal?.aborted) return; // replaced by the button's request
      return setError(err instanceof DOMException && err.name === "NotAllowedError" ? "passkey_cancelled" : "passkey_unsupported");
    }
    if (!credential) return setError("passkey_cancelled");
    const done = await post<{ next: string }>("/auth/passkey/finish", {
      challengeId: start.data.challengeId,
      credential: credential.toJSON(),
      next,
    });
    if ("error" in done) return setError(done.error);
    window.location.assign(done.data.next);
  }

  useEffect(() => {
    setReady(true);
    let cancelled = false;
    const abort = new AbortController();
    if (typeof PublicKeyCredential !== "undefined" && PublicKeyCredential.isConditionalMediationAvailable) {
      PublicKeyCredential.isConditionalMediationAvailable()
        .then((available) => {
          if (!available || cancelled) return;
          const done = ask("conditional", abort.signal).catch(() => undefined);
          conditional.current = { abort, done };
        })
        .catch(() => undefined);
    }
    return () => {
      cancelled = true;
      abort.abort();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function run() {
    setBusy(true);
    setError(null);
    try {
      if (conditional.current) {
        conditional.current.abort.abort();
        await conditional.current.done;
        conditional.current = null;
      }
      if (typeof PublicKeyCredential === "undefined") return setError("passkey_unsupported");
      await ask("optional");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="form">
      <button type="button" className="button button-secondary button-block" onClick={run} disabled={busy || !ready}>
        <Icon name="lock" />
        Sign in with a passkey
      </button>
      {error && (
        <p className="alert alert-error" role="alert">
          <Icon name="alert" />
          <span>{say(error)}</span>
        </p>
      )}
      <p className="field-label">Sign in with a passkey is new and has not been independently reviewed.</p>
    </div>
  );
}
