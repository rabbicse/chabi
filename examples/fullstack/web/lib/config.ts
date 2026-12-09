import "server-only";

// Server-side settings. None of these names start with NEXT_PUBLIC_, so Next.js
// never inlines them into code sent to the browser. They are read per call
// rather than at import time so `next build` works without them.

function required(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is not set; run examples/fullstack/configure.sh`);
  return value;
}

export function config() {
  const sessionSecret = required("SESSION_SECRET");
  if (sessionSecret.length < 32) throw new Error("SESSION_SECRET must be at least 32 characters");
  const appOrigin = new URL(process.env.APP_ORIGIN ?? "http://localhost:3000").origin;
  return {
    chabiUrl: (process.env.CHABI_URL ?? "http://localhost:8080").replace(/\/+$/, ""),
    clientId: required("CHABI_CLIENT_ID"),
    clientSecret: required("CHABI_CLIENT_SECRET"),
    apiUrl: (process.env.API_URL ?? "http://127.0.0.1:9020").replace(/\/+$/, ""),
    appOrigin,
    sessionSecret,
    // Providers whose "Continue with ..." buttons are shown: a comma-separated
    // list of google and github. Empty (the default) hides the buttons.
    socialProviders: (process.env.SOCIAL_PROVIDERS ?? "")
      .split(",")
      .map((p) => p.trim().toLowerCase())
      .filter((p, i, all) => ["google", "github"].includes(p) && all.indexOf(p) === i),
    // Experimental OPAQUE sign-up and sign-in (not independently reviewed):
    // needs CHABI_OPAQUE_KEY on Chabi. Off unless this is exactly "true".
    opaqueSignIn: process.env.OPAQUE_SIGN_IN === "true",
    // Sign-in with a passkey (new, not independently reviewed): needs
    // CHABI_PASSKEYS on Chabi. Off unless this is exactly "true"; while it is
    // off every passkey route answers 404 and no page offers a passkey.
    passkeySignIn: process.env.PASSKEY_SIGN_IN === "true",
    // Secure cookies need HTTPS. Plain http is only for local development.
    secureCookies: appOrigin.startsWith("https://"),
    // Refresh the access token when it has less than this many seconds left.
    refreshLeewaySeconds: Number(process.env.SESSION_REFRESH_LEEWAY_SECONDS ?? 30),
  };
}
