import "server-only";
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from "node:crypto";
import { config } from "./config";

// The session lives in one cookie that holds Keyora's access and refresh
// tokens, sealed with AES-256-GCM under a key derived from SESSION_SECRET.
//
//  - httpOnly: page scripts cannot read it, so an XSS bug cannot steal tokens.
//  - Secure + "__Host-" prefix (over HTTPS): sent only over TLS, only to this
//    exact host, and no subdomain can overwrite it.
//  - SameSite=Lax: not sent on cross-site POSTs, the first CSRF defence; the
//    Origin check in proxy.ts is the second.
//  - Sealed: the browser holds an opaque blob. The tokens and the personal
//    data inside the JWT are unreadable, and a changed byte fails to open.

export type Session = {
  accessToken: string;
  refreshToken: string;
  /** Access-token expiry, in seconds since the epoch. */
  expiresAt: number;
  /** How long the refresh token lives, in seconds; used as the cookie lifetime. */
  refreshTtl: number;
  sessionId: string;
};

export type TokenResponse = {
  access_token: string;
  expires_in: number;
  refresh_token: string;
  refresh_expires_in?: number;
  session_id?: string;
};

export function sessionFromTokens(t: TokenResponse): Session {
  return {
    accessToken: t.access_token,
    refreshToken: t.refresh_token,
    expiresAt: Math.floor(Date.now() / 1000) + t.expires_in,
    refreshTtl: t.refresh_expires_in ?? 30 * 24 * 3600,
    sessionId: t.session_id ?? "",
  };
}

export function sessionCookieName(): string {
  return config().secureCookies ? "__Host-keyora-session" : "keyora-session";
}

export function sessionCookieOptions(maxAge: number) {
  return { httpOnly: true, secure: config().secureCookies, sameSite: "lax" as const, path: "/", maxAge };
}

let cachedKey: { secret: string; key: Buffer } | undefined;
function sealingKey(): Buffer {
  const secret = config().sessionSecret;
  if (cachedKey?.secret !== secret) {
    const key = Buffer.from(hkdfSync("sha256", secret, "keyora-fullstack", "session cookie v1", 32));
    cachedKey = { secret, key };
  }
  return cachedKey.key;
}

export function seal(session: Session): string {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", sealingKey(), iv);
  cipher.setAAD(Buffer.from(sessionCookieName()));
  const body = Buffer.concat([cipher.update(JSON.stringify(session), "utf8"), cipher.final()]);
  return "v1." + Buffer.concat([iv, cipher.getAuthTag(), body]).toString("base64url");
}

export function unseal(value: string | undefined): Session | null {
  if (!value?.startsWith("v1.")) return null;
  try {
    const raw = Buffer.from(value.slice(3), "base64url");
    const decipher = createDecipheriv("aes-256-gcm", sealingKey(), raw.subarray(0, 12));
    decipher.setAAD(Buffer.from(sessionCookieName()));
    decipher.setAuthTag(raw.subarray(12, 28));
    const json = Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]).toString("utf8");
    const s = JSON.parse(json) as Session;
    return typeof s.accessToken === "string" && typeof s.refreshToken === "string" ? s : null;
  } catch {
    return null; // tampered, truncated, or sealed under another secret
  }
}
