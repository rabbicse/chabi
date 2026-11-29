import "server-only";

export type AccessClaims = {
  sub: string;
  email?: string;
  sid?: string;
  roles?: string[];
  permissions?: string[];
  exp: number;
};

// Reads the claims of an access token for display and for hiding links the
// user cannot use. No signature check is needed here: the token came straight
// from Keyora and reached us inside a sealed cookie only this server can
// open. This is not the security boundary: the Go API verifies every token
// itself and makes the real authorization decision.
export function readClaims(accessToken: string): AccessClaims {
  const payload = accessToken.split(".")[1] ?? "";
  return JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as AccessClaims;
}

export const can = (c: AccessClaims | null, permission: string) => !!c?.permissions?.includes(permission);
export const hasRole = (c: AccessClaims | null, role: string) => !!c?.roles?.includes(role);
