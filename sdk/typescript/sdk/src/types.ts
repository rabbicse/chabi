/**
 * The results the clients return. Members are camelCase; `raw` is Chabi's answer as it
 * was received, so a member this version does not name is still reachable.
 */

/**
 * The values of user fields, by the name of the field. The object has no prototype, so a
 * name that it does not have is undefined, "constructor" too.
 */
export type UserFields = Record<string, string | number | boolean>;

/**
 * Values to set. A whole number must be a safe integer (Number.isSafeInteger). What is undefined
 * is left out. `null` clears a field in an update, and is the same as no value in a registration.
 */
export type UserFieldsInput = Record<string, string | number | boolean | null | undefined>;

/** What is left out, or undefined, keeps its value. */
export interface ProfileUpdate {
  name?: string;
  fields?: UserFieldsInput;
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

/** An invitation as an administrator sees it. It never has the token. */
export interface Invitation {
  id: string;
  tenantId: string;
  email: string;
  /** Empty when none was given. */
  name: string;
  status: "pending" | "accepted" | "revoked" | "expired" | (string & {});
  /** The roles and groups that the person gets. They can name ones that were deleted since. */
  roleIds: string[];
  groupIds: string[];
  /** The values that the person gets; empty unless the status is `pending`. */
  fields: UserFields;
  invitedByType: "root" | "user" | (string & {});
  /** Who sent it last: a user ID when `invitedByType` is `user`. */
  invitedBy: string;
  /** Whether Chabi mailed the current token, and so gave it to nobody else. */
  mailed: boolean;
  /** The user it created, once it is accepted. */
  userId?: string;
  /** As Chabi sent it (RFC 3339), and so are the other times. */
  expiresAt: string;
  createdAt: string;
  updatedAt: string;
  /** When it was accepted or revoked. */
  closedAt?: string;
  raw: Record<string, unknown>;
}

/**
 * The answer to sending an invitation. `token` and `raw` can be read as properties only: they
 * are not printed, and a copy (`{ ...sent }`) or JSON does not have them.
 */
export interface SentInvitation {
  invitation: Invitation;
  /**
   * There only when Chabi did not mail it (`sendEmail: false`), and only this once. It is a
   * secret: whoever has it can create the account.
   */
  readonly token?: string;
  readonly raw: Record<string, unknown>;
}

/** How an invitation is sent. */
export interface InvitationSending {
  /** How long the token works: from 3600 to 2592000 seconds (30 days), and 604800 (7 days) unless given. */
  expiresInSeconds?: number;
  /** With `false` Chabi mails nothing, and the answer has the token. */
  sendEmail?: boolean;
}

export interface InvitationInput extends InvitationSending {
  email: string;
  name?: string;
  /** At most 50 roles, and as many groups. */
  roleIds?: string[];
  groupIds?: string[];
  /** Values of any field of the tenant, also of those that only administrators see. */
  fields?: UserFieldsInput;
}

/** One page of a list of invitations, or of those with one status. */
export interface InvitationPage extends Page {
  /** Only those with this status; left out or empty, all of them. */
  status?: "pending" | "accepted" | "revoked" | "expired" | "";
}

/** What the invited person may see before accepting. */
export interface InvitationInfo {
  tenantName: string;
  email: string;
  /** Empty when the administrator gave none. */
  name: string;
  /** As Chabi sent it (RFC 3339). */
  expiresAt: string;
  raw: Record<string, unknown>;
}

export interface InvitationAcceptance {
  /** The token of the invitation. */
  token: string;
  password: string;
  /** Left out, the name in the invitation stays. */
  name?: string;
  /** Values of the fields that users edit. What is left out keeps the value in the invitation, and `null` clears it. */
  fields?: UserFieldsInput;
}
