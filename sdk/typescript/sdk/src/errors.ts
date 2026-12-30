import type { ErrorCode } from "./codes.js";

/** Defines a member that is readable as a property and absent from keys, spreads, JSON and util.inspect. */
function hide(target: object, name: string, value: unknown): void {
  Object.defineProperty(target, name, { value, enumerable: false, writable: false, configurable: false });
}

/** How far a chain of causes is followed for a code. */
const MAX_CAUSE_DEPTH = 5;

/** A member of a foreign error, or undefined when reading it throws. */
function read(value: unknown, name: string): unknown {
  try {
    return typeof value === "object" && value !== null ? (value as Record<string, unknown>)[name] : undefined;
  } catch {
    return undefined;
  }
}

/**
 * A stand-in for an error that came from outside the SDK (a failed fetch, a broken
 * stream), holding its `name` and `code` and nothing else.
 *
 * The original is never kept: util.inspect prints a cause in full, and a fetch error
 * can quote a header value in its message, hold the unparsed bytes of an answer, or
 * carry the request. The name is that of the error itself; the code is its own or the
 * first one down its chain of causes (where Node puts ECONNREFUSED). Either is kept
 * only when it is a short plain identifier.
 */
export function safeCause(original: unknown): Error {
  const safe = new Error("the request failed; only the name and the code of the failure are kept");
  const name = read(original, "name");
  if (typeof name === "string" && /^[A-Za-z][A-Za-z0-9]{0,39}$/.test(name)) safe.name = name;
  let link = original;
  for (let depth = 0; depth < MAX_CAUSE_DEPTH && link !== undefined && link !== null; depth++) {
    const code = read(link, "code");
    if (typeof code === "string" && /^[A-Z][A-Z0-9_]{0,39}$/.test(code)) {
      (safe as Error & { code?: string }).code = code;
      break;
    }
    link = read(link, "cause");
  }
  return safe;
}

/** The options of an error whose cause comes from outside the SDK: the cause is replaced by its stand-in. */
function withSafeCause(options: { cause?: unknown } | undefined): { cause?: unknown } | undefined {
  return options !== undefined && "cause" in options ? { cause: safeCause(options.cause) } : undefined;
}

/**
 * The base of every error the SDK raises. `code` is the stable part: Chabi's code,
 * unchanged, or one of the SDK's own.
 *
 * No error's message, string form or JSON form holds a token, a password, a secret or
 * `details`: an application that logs or returns the error as it is does not leak one.
 */
export class ChabiError extends Error {
  readonly code: ErrorCode;

  constructor(code: ErrorCode, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.code = code;
  }

  /** `name`, `code` and `message`, plus `status`, `requestId` and `retryAfter` where the error has them. Nothing else. */
  toJSON(): Record<string, unknown> {
    const json: Record<string, unknown> = { name: this.name, code: this.code, message: this.message };
    const own = this as unknown as Record<string, unknown>;
    for (const key of ["status", "requestId", "retryAfter"]) {
      if (own[key] !== undefined) json[key] = own[key];
    }
    return json;
  }
}

export interface ApiErrorInit {
  status: number;
  code: string;
  message: string;
  details?: Record<string, string>;
  requestId?: string;
  retryAfter?: number;
}

/** An answer from Chabi that is an error. */
export class ChabiApiError extends ChabiError {
  readonly status: number;
  /** `error.details` of the answer. Readable as a property only: it can hold what a user typed. */
  declare readonly details: Readonly<Record<string, string>>;
  /** `meta.request_id` or the `X-Request-ID` header. */
  readonly requestId: string | undefined;
  /** The `Retry-After` header, in seconds. */
  readonly retryAfter: number | undefined;

  constructor(init: ApiErrorInit) {
    super(init.code, init.message);
    this.status = init.status;
    this.requestId = init.requestId;
    this.retryAfter = init.retryAfter;
    hide(this, "details", Object.freeze({ ...init.details }));
  }
}

/**
 * The answers to a refresh that end a session. Every other failure leaves it as it was.
 * `account_disabled` is one of them because Chabi has used the token up, and revoked the
 * session, when it answers that (src/internal/service/auth.go, Refresh): the same token
 * sent again would be reported as a stolen one.
 */
const REFUSED_REFRESH: readonly string[] = ["invalid_refresh_token", "refresh_token_reused", "invalid_grant", "account_disabled"];

/** Whether the failure of a refresh is an answer of Chabi that ends the session, so that the user has to sign in again. */
export function endsSession(error: unknown): error is ChabiApiError {
  return error instanceof ChabiApiError && REFUSED_REFRESH.includes(error.code);
}

/** The errors of refreshes that used their token up and brought no tokens. */
const usedUp = new WeakSet<object>();

/** Marks such an error. The clients do it; it is not exported from any entry. */
export function markTokenUsedUp(error: unknown): void {
  if (error instanceof ChabiError) usedUp.add(error);
}

/**
 * Whether a refresh failed after Chabi answered it with 200 and data in its envelope: the
 * refresh token is used up, so the session is over, though no code says so.
 */
export function usedTokenUp(error: unknown): boolean {
  return typeof error === "object" && error !== null && usedUp.has(error);
}

/** The password was right and the user has MFA: finish with `mfaToken` and a code. */
export class MfaRequiredError extends ChabiApiError {
  /** Readable as a property only: it is half of a sign-in. */
  declare readonly mfaToken: string;
  /** Seconds the `mfaToken` is good for; 0 when Chabi did not say. */
  readonly expiresIn: number;

  constructor(init: ApiErrorInit) {
    super(init);
    this.expiresIn = Number(init.details?.expires_in) || 0;
    hide(this, "mfaToken", init.details?.mfa_token ?? "");
  }
}

/**
 * The password was right, the tenant requires MFA of the user and the user has none. There
 * is no session yet: set up an authenticator app with `beginMfaEnrollment`, then send its
 * first code with the same `enrollmentToken` in place of an `mfaToken`.
 */
export class MfaEnrollmentRequiredError extends ChabiApiError {
  /** Readable as a property only: whoever has it can set up the user's authenticator. */
  declare readonly enrollmentToken: string;
  /** Seconds the `enrollmentToken` is good for; 0 when Chabi did not say. */
  readonly expiresIn: number;

  constructor(init: ApiErrorInit) {
    super(init);
    this.expiresIn = Number(init.details?.expires_in) || 0;
    hide(this, "enrollmentToken", init.details?.enrollment_token ?? "");
  }
}

/**
 * No usable answer. Code "unavailable": the network failed, the request timed out, or
 * the answer was a redirect. Code "invalid_response": the answer was not JSON, not the
 * documented shape, or its `state` or `iss` did not match the request.
 */
export class ChabiUnavailableError extends ChabiError {
  /** `cause` is not kept: the error holds a stand-in with the cause's name and code (see safeCause). */
  constructor(code: "unavailable" | "invalid_response", message: string, options?: { cause?: unknown }) {
    super(code, message, withSafeCause(options));
  }
}

/**
 * The session is over and the user has to sign in again. `cause` says what ended it, when
 * an answer did: Chabi's error, or a ChabiUnavailableError (`invalid_response`) for an
 * answer to a refresh without usable tokens.
 */
export class SignedOutError extends ChabiError {
  declare readonly cause: ChabiApiError | ChabiUnavailableError | undefined;

  constructor(cause?: ChabiApiError | ChabiUnavailableError) {
    super("signed_out", "the session has ended; sign in again", cause ? { cause } : undefined);
  }
}

/**
 * An access token was refused. The message is the same whatever the cause, so that
 * an answer built from the error tells the caller nothing; the cause is in `reason`,
 * which is for the application's own log and is readable as a property only.
 */
export class TokenError extends ChabiError {
  readonly status = 401 as const;
  declare readonly reason: string;

  constructor(code: "missing_token" | "invalid_token" | "token_expired", reason: string) {
    super(code, "the access token was not accepted");
    hide(this, "reason", reason);
  }
}

/** The token is valid and does not carry the permission or role that is needed. */
export class ForbiddenError extends ChabiError {
  readonly status = 403 as const;

  constructor(message = "the token does not allow this") {
    super("forbidden", message);
  }
}

/** The token's key is not cached and the signing keys could not be fetched. Not a verdict on the token. */
export class KeysUnavailableError extends ChabiError {
  readonly status = 503 as const;

  constructor(message = "the identity server's keys are not available", options?: { cause?: unknown }) {
    // As in ChabiUnavailableError: a stand-in for the cause, never the cause.
    super("identity_unavailable", message, withSafeCause(options));
  }
}

// The names are set on the prototypes, not read from constructor.name, so they survive
// a minifier and do not show up as an own member of every error.
for (const [type, name] of [
  [ChabiError, "ChabiError"],
  [ChabiApiError, "ChabiApiError"],
  [MfaRequiredError, "MfaRequiredError"],
  [MfaEnrollmentRequiredError, "MfaEnrollmentRequiredError"],
  [ChabiUnavailableError, "ChabiUnavailableError"],
  [SignedOutError, "SignedOutError"],
  [TokenError, "TokenError"],
  [ForbiddenError, "ForbiddenError"],
  [KeysUnavailableError, "KeysUnavailableError"],
] as const) {
  Object.defineProperty(type.prototype, "name", { value: name, enumerable: false, writable: true, configurable: true });
}

/**
 * Builds the error for an error answer of Chabi. `mfa_required` with an `mfa_token` in
 * its details is the MFA step of a sign-in and gets its own type, and so does
 * `mfa_enrollment_required` with an `enrollment_token`.
 */
export function apiError(init: ApiErrorInit): ChabiApiError {
  const mfaToken = init.details?.mfa_token;
  if (init.code === "mfa_required" && typeof mfaToken === "string" && mfaToken !== "") {
    return new MfaRequiredError(init);
  }
  const enrollmentToken = init.details?.enrollment_token;
  if (init.code === "mfa_enrollment_required" && typeof enrollmentToken === "string" && enrollmentToken !== "") {
    return new MfaEnrollmentRequiredError(init);
  }
  return new ChabiApiError(init);
}
