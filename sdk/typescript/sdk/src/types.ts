/**
 * The results the clients return. Members are camelCase; `raw` is Chabi's answer as it
 * was received, so a member this version does not name is still reachable.
 */

export interface User {
  id: string;
  email: string;
  name: string;
  emailVerified: boolean;
  raw: Record<string, unknown>;
}

export interface Profile extends User {
  roles: string[];
  permissions: string[];
}

export interface Tokens {
  accessToken: string;
  tokenType: "Bearer";
  /** Seconds, as Chabi sent it. */
  expiresIn: number;
  /** Milliseconds since the epoch, worked out from the client's clock when the answer arrived. */
  expiresAt: number;
  refreshToken?: string;
  refreshExpiresIn?: number;
  sessionId?: string;
  scope?: string;
  idToken?: string;
  device?: { id: string; token?: string };
  user?: User;
  raw: Record<string, unknown>;
}

export interface Authorization {
  code: string;
  state: string;
  redirectUri: string;
  redirectTo: string;
  expiresIn: number;
  iss: string;
  device?: { id: string; token?: string };
  raw: Record<string, unknown>;
}

export interface Introspection {
  active: boolean;
  sub?: string;
  tid?: string;
  clientId?: string;
  sid?: string;
  email?: string;
  roles: string[];
  permissions: string[];
  iss?: string;
  exp?: number;
  iat?: number;
  raw: Record<string, unknown>;
}
