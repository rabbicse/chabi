/**
 * PKCE with the S256 method of RFC 7636, and the random values and the comparison that
 * an authorization request needs. Web Crypto only, so that Node and a browser run the
 * same code.
 *
 * New, not independently reviewed, not published yet.
 */

export interface Pkce {
  /** Stays with the application until the code is exchanged. A secret. */
  verifier: string;
  /** The SHA-256 of the verifier, which goes with the authorization request. */
  challenge: string;
  method: "S256";
}

function base64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

/** `bytes` bytes from the platform's secure random source, in base64url. */
export function randomToken(bytes = 32): string {
  return base64url(globalThis.crypto.getRandomValues(new Uint8Array(bytes)));
}

/** Whether two strings are equal. Every character is compared: there is no early exit at the first difference. */
export function sameString(a: string, b: string): boolean {
  let difference = a.length ^ b.length;
  for (let i = 0; i < a.length; i++) difference |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return difference === 0;
}

/** The S256 challenge of a verifier: base64url of its SHA-256. */
export async function challengeOf(verifier: string): Promise<string> {
  const digest = await globalThis.crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return base64url(new Uint8Array(digest));
}

/** A fresh verifier of 32 random bytes and its challenge. */
export async function createPkce(): Promise<Pkce> {
  const verifier = randomToken();
  return { verifier, challenge: await challengeOf(verifier), method: "S256" };
}
