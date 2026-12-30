/**
 * The results the clients return. Members are camelCase; `raw` is Chabi's answer as it
 * was received, so a member this version does not name is still reachable.
 */

/**
 * The values of user fields, by the name of the field. The object has no prototype, so a
 * name that it does not have is undefined, "constructor" too.
 */
export type UserFields = Record<string, string | number | boolean>;

/** Values to set. A whole number must be a safe integer (Number.isSafeInteger). What is left out, or undefined, is not sent. */
export type UserFieldsInput = Record<string, string | number | boolean | undefined>;

/** What is left out, or undefined, keeps its value. */
export interface ProfileUpdate {
  name?: string;
  /** Values to set. `null` clears one. */
  fields?: Record<string, string | number | boolean | null | undefined>;
}

/** A field that users fill in when they sign up. */
export interface SignUpField {
  /** The key of the value in `fields`. */
  name: string;
  /** What a form calls the field. */
  label: string;
  type: "string" | "integer" | "boolean" | (string & {});
  /** The only values a string can have; empty when any text is allowed, and for the other types. */
  options: string[];
  /** The most characters a string can have; 0 for the other types. */
  maxLength: number;
  requiredAtSignUp: boolean;
  raw: Record<string, unknown>;
}

export interface User {
  id: string;
  email: string;
  name: string;
  emailVerified: boolean;
  /** The values that the user, or an administrator who asks, may see; empty when there are none. */
  fields: UserFields;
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
  /** Only after a sign-in that set up MFA, and only this once: show them to the user. */
  recoveryCodes?: string[];
  raw: Record<string, unknown>;
}

/** The authenticator app that `beginMfaEnrollment` set up, waiting for its first code. */
export interface MfaEnrollment {
  /** The key, to type into the app. */
  secret: string;
  /** An `otpauth://` URI that holds the key: show it as a QR code. */
  otpauthUri: string;
  /** Seconds the set-up waits for the first code. */
  expiresIn: number;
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
  /** Only after a sign-in that set up MFA, and only this once: show them to the user. */
  recoveryCodes?: string[];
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

/** A set of users of a tenant who all have the roles of the group. */
export interface Group {
  id: string;
  tenantId: string;
  name: string;
  description: string;
  /** As Chabi sent it (RFC 3339), and so is `updatedAt`. */
  createdAt: string;
  updatedAt: string;
  raw: Record<string, unknown>;
}

/** A role of a tenant, with the names of its permissions. */
export interface Role {
  id: string;
  tenantId: string;
  name: string;
  description: string;
  permissions: string[];
  /** As Chabi sent it (RFC 3339), and so is `updatedAt`. */
  createdAt: string;
  updatedAt: string;
  raw: Record<string, unknown>;
}

export interface GroupInput {
  name: string;
  /** At most 500 bytes. */
  description?: string;
}

/** What is left out keeps its value. An empty `description` clears it. */
export interface GroupUpdate {
  name?: string;
  description?: string;
}

/** One page of a list. */
export interface Page {
  /** 20 unless given, and at most 100. A page with fewer entries than its limit is the last one. */
  limit?: number;
  offset?: number;
}
