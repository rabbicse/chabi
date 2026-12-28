import type { ErrorCode } from "./codes.js";

/** Defines a member that is readable as a property and absent from keys, spreads, JSON and util.inspect. */
function hide(target: object, name: string, value: unknown): void {
  Object.defineProperty(target, name, { value, enumerable: false, writable: false, configurable: false });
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
 * No usable answer. Code "unavailable": the network failed, the request timed out, or
 * the answer was a redirect. Code "invalid_response": the answer was not JSON, not the
 * documented shape, or its `state` or `iss` did not match the request.
 */
export class ChabiUnavailableError extends ChabiError {
  constructor(code: "unavailable" | "invalid_response", message: string, options?: { cause?: unknown }) {
    super(code, message, options);
  }
}

/** The session is over and the user has to sign in again. `cause` is the answer that ended it, when there was one. */
export class SignedOutError extends ChabiError {
  declare readonly cause: ChabiApiError | undefined;

  constructor(cause?: ChabiApiError) {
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

/** The signing keys could not be fetched and none are cached. Not a verdict on the token. */
export class KeysUnavailableError extends ChabiError {
  readonly status = 503 as const;

  constructor(message = "the identity server's keys are not available", options?: { cause?: unknown }) {
    super("identity_unavailable", message, options);
  }
}

// The names are set on the prototypes, not read from constructor.name, so they survive
// a minifier and do not show up as an own member of every error.
for (const [type, name] of [
  [ChabiError, "ChabiError"],
  [ChabiApiError, "ChabiApiError"],
  [MfaRequiredError, "MfaRequiredError"],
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
 * its details is the MFA step of a sign-in and gets its own type.
 */
export function apiError(init: ApiErrorInit): ChabiApiError {
  const mfaToken = init.details?.mfa_token;
  if (init.code === "mfa_required" && typeof mfaToken === "string" && mfaToken !== "") {
    return new MfaRequiredError(init);
  }
  return new ChabiApiError(init);
}
