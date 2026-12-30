/**
 * @chabi/sdk/verify: checks Chabi access tokens in the service that receives them,
 * without a call to Chabi per request. The rules are those of Chabi's own guard
 * (`src/guard`), but for two: the token must say it is an access token, and a token that
 * is bound to a client's key is refused.
 *
 * Such a token (DPoP) is any with a `cnf` claim. The guard checks the proof that must come
 * with it; this verifier does not, and refuses it with the reason `cnf`. A service that
 * wants such tokens can ask Chabi (introspection), which reports the key in `cnf`; it still
 * has to check the proof itself.
 *
 * `jose` checks the signature and the registered claims. Which algorithms are accepted,
 * which key may verify which algorithm, and when the key set is fetched are decided
 * here and in `./jwks.js`, before `jose` sees the token.
 *
 * New, not independently reviewed, not published yet.
 */
import { decodeProtectedHeader, errors, importJWK, jwtVerify } from "jose";
import { ForbiddenError, TokenError } from "./errors.js";
import { readFields } from "./fields.js";
import { positive } from "./http.js";
import { ALGORITHMS, KeyCache } from "./jwks.js";
import type { Algorithm } from "./jwks.js";
import type { UserFields } from "./types.js";

export type { Algorithm } from "./jwks.js";

/** A longer token is refused without being parsed. */
export const MAX_TOKEN_BYTES = 16 * 1024;

/** The most leeway a verifier can be given for `exp` and `nbf`. */
export const MAX_LEEWAY_SECONDS = 300;

/** How many imported keys are kept. A key set of Chabi holds a handful. */
const MAX_IMPORTED_KEYS = 64;

/** Three runs of base64url characters with a dot between them, and nothing else. Only the last, the signature, may be empty. */
const COMPACT = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/;

const BASE64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/**
 * Whether a segment is the one way to write its bytes: the bits of its last character
 * that no byte uses are zero. A lenient decoder ignores them, so without this a token
 * could be altered and still verify. Chabi's guard decodes strictly.
 */
function canonical(segment: string): boolean {
  const rest = segment.length % 4;
  if (rest === 0) return true;
  if (rest === 1) return false;
  return BASE64URL.indexOf(segment.charAt(segment.length - 1)) % (rest === 2 ? 16 : 4) === 0;
}

/** The claims that Chabi's guard reads as a string, as a whole number and as a list of strings. */
const TEXT_CLAIMS = ["iss", "sub", "jti", "sid", "tid", "client_id", "email", "token_use", "name", "nonce", "at_hash"];
const NUMBER_CLAIMS = ["exp", "nbf", "iat", "auth_time"];
const LIST_CLAIMS = ["roles", "permissions"];

/**
 * Whether every claim that Chabi's guard reads has a type the guard can read it as.
 * The guard (`src/jwt`) decodes the payload into a struct and refuses the token when a
 * member does not fit. `null` is read as absent, and as "" in a list.
 *
 * `fields` is read more strictly than the guard does, which leaves its values as JSON: each
 * must be a string, a boolean or a safe integer, so that none is given on as another one.
 */
function wellTyped(payload: Record<string, unknown>): boolean {
  const absent = (value: unknown): boolean => value === undefined || value === null;
  const text = (value: unknown): boolean => absent(value) || typeof value === "string";
  const list = (value: unknown): boolean => absent(value) || (Array.isArray(value) && value.every(text));
  return (
    TEXT_CLAIMS.every((name) => text(payload[name])) &&
    NUMBER_CLAIMS.every((name) => absent(payload[name]) || Number.isSafeInteger(payload[name])) &&
    LIST_CLAIMS.every((name) => list(payload[name])) &&
    (typeof payload.aud === "string" || list(payload.aud)) &&
    (absent(payload.email_verified) || typeof payload.email_verified === "boolean") &&
    readFields(payload.fields) !== undefined
  );
}

/** The claims whose name is given as the reason when `jose` refuses one. */
const CLAIM_REASONS: readonly string[] = ["iss", "aud", "sub", "exp", "nbf", "iat"];

export interface VerifierOptions {
  /** The `iss` of the tokens to accept: Chabi's issuer. Trailing slashes are dropped. */
  issuer: string;
  /** The application the tokens must be for (its client ID), or several: `aud` must hold one of them. */
  audience: string | string[];
  /** Where the key set is served. Default: the issuer + "/.well-known/jwks.json". */
  jwksUrl?: string;
  /** The algorithms to accept. Default, and the most that can be listed: RS256, RS384, RS512. */
  algorithms?: Algorithm[];
  /** How long fetched keys are used without asking again. Default 300. */
  cacheTtlSeconds?: number;
  /** How far the clocks of Chabi and this service may differ. Default 0, at most 300. */
  leewaySeconds?: number;
  /** The time limit of one fetch of the key set. Default 5000. */
  timeoutMs?: number;
  /** How long a verification with a known but stale key waits for a fetch of the key set. Default 1000. */
  staleWaitMs?: number;
  /** Allows a key set over plain HTTP from a host that is not this machine. */
  allowInsecureHttp?: boolean;
  fetch?: typeof globalThis.fetch;
  /** The time in milliseconds. Default `Date.now`. */
  now?: () => number;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** The list, with `null` read as "" and any other member that is not a string left out; `[]` when it is not a list. */
function strings(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.map((member) => (member === null ? "" : member)).filter((member): member is string => typeof member === "string");
}

function deepFreeze<T>(value: T): T {
  if (typeof value === "object" && value !== null && !Object.isFrozen(value)) {
    for (const member of Object.values(value)) deepFreeze(member);
    Object.freeze(value);
  }
  return value;
}

/**
 * What a verified access token says. A member the token does not have, or has as null,
 * is undefined (`roles`, `permissions` and `fields`: empty); a token with a member of another
 * type than the one here does not verify. `raw` is the whole payload as it was signed.
 * The lists and `raw` are frozen.
 */
export class Claims {
  readonly iss: string;
  readonly sub: string;
  readonly aud: string[];
  /** Seconds since 1970. */
  readonly exp: number;
  readonly nbf?: number;
  readonly iat?: number;
  readonly jti?: string;
  /** The session the token belongs to; a client-credentials token has none. */
  readonly sid?: string;
  /** The tenant. */
  readonly tid?: string;
  readonly clientId?: string;
  readonly email?: string;
  readonly roles: string[];
  readonly permissions: string[];
  /** The values of the user fields that the application lists, as they were when the token was issued; empty when there are none. */
  readonly fields: Readonly<UserFields>;
  readonly raw: Readonly<Record<string, unknown>>;

  /** `payload` is a payload that has been verified: `iss`, `sub` and `exp` are there and of the right type. */
  constructor(payload: Record<string, unknown>) {
    const text = (name: string): string | undefined => (typeof payload[name] === "string" ? (payload[name] as string) : undefined);
    const number = (name: string): number | undefined => (typeof payload[name] === "number" ? (payload[name] as number) : undefined);

    this.iss = payload.iss as string;
    this.sub = payload.sub as string;
    this.aud = Object.freeze(typeof payload.aud === "string" ? [payload.aud] : strings(payload.aud)) as string[];
    this.exp = payload.exp as number;
    this.nbf = number("nbf");
    this.iat = number("iat");
    this.jti = text("jti");
    this.sid = text("sid");
    this.tid = text("tid");
    this.clientId = text("client_id");
    this.email = text("email");
    this.roles = Object.freeze(strings(payload.roles)) as string[];
    this.permissions = Object.freeze(strings(payload.permissions)) as string[];
    this.fields = Object.freeze(readFields(payload.fields) ?? (Object.create(null) as UserFields));
    this.raw = deepFreeze(payload);
  }

  hasPermission(permission: string): boolean {
    return this.permissions.includes(permission);
  }

  hasRole(role: string): boolean {
    return this.roles.includes(role);
  }

  /** These claims, when the token carries every one of `permissions`; else throws a ForbiddenError. */
  requirePermissions(...permissions: string[]): this {
    if (!permissions.every((permission) => this.hasPermission(permission))) throw new ForbiddenError();
    return this;
  }

  /** These claims, when the token carries at least one of `roles`; else, and with no role listed, throws a ForbiddenError. */
  requireAnyRole(...roles: string[]): this {
    if (!roles.some((role) => this.hasRole(role))) throw new ForbiddenError();
    return this;
  }
}

/**
 * The token of an `Authorization: Bearer <token>` header value: the scheme in any case,
 * one or more spaces, and a token without white space. Anything else is undefined.
 * The token is not checked; that is `verify`.
 */
export function bearerToken(authorization: string | null | undefined): string | undefined {
  // Not a string (a list of header values, say) is not turned into one.
  if (typeof authorization !== "string") return undefined;
  return /^Bearer +(\S+)$/i.exec(authorization)?.[1];
}

export interface Verifier {
  /**
   * The claims of an access token of the configured issuer for the configured
   * application. Rejects with a TokenError (`token_expired` for a token that is sound
   * and past its time, `invalid_token` for everything else), or with a
   * KeysUnavailableError when the token's key is not known and the last fetch of the key
   * set failed: that is an outage, not a verdict on the token.
   */
  verify(token: string): Promise<Claims>;
  /**
   * `verify` for the value of a request's Authorization header. Without a bearer token
   * in it, rejects with a TokenError of code `missing_token`.
   */
  authenticate(authorization: string | null | undefined): Promise<Claims>;
}

function invalid(reason: string): TokenError {
  return new TokenError("invalid_token", reason);
}

/** The reason to refuse a payload for what `jose` does not check, or undefined when there is none. */
function flaw(payload: Record<string, unknown>): string | undefined {
  if (!wellTyped(payload)) return "claims";
  if (typeof payload.sub !== "string" || payload.sub === "") return "sub";
  // An ID token has the same issuer, audience, key and algorithm. Only this tells them apart.
  if (payload.token_use !== "access") return "token_use";
  // Bound to a client's key, and the proof that must come with it is not checked here.
  // A cnf that names no key, null too, is no bearer token's either.
  if (payload.cnf !== undefined) return "cnf";
  return undefined;
}

/**
 * The refusal for what `jose` threw. Nothing of the thrown error is kept, neither as the
 * cause nor in the reason: it can hold the payload of the token. The reason is one of a
 * fixed set of words.
 */
function refusal(thrown: unknown): TokenError {
  // Chabi's guard reads the claims before it looks at any of them, so a claim of the
  // wrong type is the refusal, whatever else is wrong. `jose` has checked the signature
  // by the time it reports on a claim.
  if (thrown instanceof errors.JWTClaimValidationFailed && !wellTyped(thrown.payload)) return invalid("claims");
  if (thrown instanceof errors.JWTExpired) {
    // `jose` looks at `exp` last, after the signature, the issuer and the audience.
    // "Expired" tells a client to refresh, so the token must be good in every other way.
    const reason = flaw(thrown.payload);
    return reason === undefined ? new TokenError("token_expired", "exp") : invalid(reason);
  }
  if (thrown instanceof errors.JWTClaimValidationFailed) {
    const claim: unknown = thrown.claim;
    // The Go SDK says what the token is before it says when it begins.
    if (claim === "nbf") return invalid(flaw(thrown.payload) ?? (thrown.payload.exp === undefined ? "exp" : "nbf"));
    return invalid(typeof claim === "string" && CLAIM_REASONS.includes(claim) ? claim : "claims");
  }
  if (thrown instanceof errors.JWSSignatureVerificationFailed) return invalid("signature");
  if (thrown instanceof errors.JOSEAlgNotAllowed) return invalid("algorithm");
  if (thrown instanceof errors.JWSInvalid || thrown instanceof errors.JWTInvalid) return invalid("malformed");
  return invalid("verification");
}

/**
 * Makes a verifier. Throws a TypeError when the options cannot be used: no issuer, no
 * audience, an algorithm other than RS256, RS384 and RS512, a leeway outside 0 to 300
 * seconds, or a key set URL over plain HTTP that was not allowed.
 */
export function createVerifier(options: VerifierOptions): Verifier {
  if (!isRecord(options)) throw new TypeError("createVerifier needs options");

  if (typeof options.issuer !== "string") throw new TypeError("issuer is required");
  const issuer = options.issuer.replace(/\/+$/, "");
  if (issuer === "") throw new TypeError("issuer is required");

  // Without an audience, a token that Chabi issued to any other application would pass.
  // A copy: what the caller does with the list afterwards changes nothing here.
  const given: unknown = options.audience;
  const audience: string[] = typeof given === "string" ? [given] : Array.isArray(given) ? [...(given as string[])] : [];
  if (audience.length === 0 || !audience.every((one) => typeof one === "string" && one !== "")) {
    throw new TypeError("audience is required: the client ID the tokens must be for, or a list of them");
  }

  const algorithms: readonly Algorithm[] = options.algorithms === undefined ? ALGORITHMS : options.algorithms;
  if (!Array.isArray(algorithms) || algorithms.length === 0 || !algorithms.every((one) => ALGORITHMS.includes(one))) {
    throw new TypeError("algorithms must be a list of RS256, RS384 and RS512, and not empty");
  }
  const accepted: ReadonlySet<unknown> = new Set(algorithms);

  const leewaySeconds = options.leewaySeconds ?? 0;
  if (typeof leewaySeconds !== "number" || !(leewaySeconds >= 0 && leewaySeconds <= MAX_LEEWAY_SECONDS)) {
    throw new TypeError(`leewaySeconds must be between 0 and ${MAX_LEEWAY_SECONDS}`);
  }

  const staleWaitMs = options.staleWaitMs ?? 1000;
  if (typeof staleWaitMs !== "number" || !Number.isFinite(staleWaitMs) || staleWaitMs < 0) {
    throw new TypeError("staleWaitMs must be a number, 0 or above");
  }

  const now = options.now ?? Date.now;
  const cache = new KeyCache({
    url: options.jwksUrl ?? `${issuer}/.well-known/jwks.json`,
    fetch: options.fetch,
    cacheTtlMs: positive(options.cacheTtlSeconds, 300, "cacheTtlSeconds") * 1000,
    timeoutMs: positive(options.timeoutMs, 5000, "timeoutMs"),
    staleWaitMs,
    allowInsecureHttp: options.allowInsecureHttp === true,
    now,
  });

  /**
   * Imported keys by key ID and algorithm, each with the key material it was made
   * from: when the key set comes back with other material under the same ID, the key
   * is imported again, so an imported key never outlives the set it came from.
   */
  const imported = new Map<string, { n: string; e: string; key: Awaited<ReturnType<typeof importJWK>> }>();

  async function importKey(kid: string, alg: Algorithm, jwk: JsonWebKey): Promise<Awaited<ReturnType<typeof importJWK>>> {
    const slot = `${alg} ${kid}`;
    const known = imported.get(slot);
    if (known !== undefined && known.n === jwk.n && known.e === jwk.e) return known.key;
    // The key is imported for this one algorithm, whatever the entry says or leaves out.
    const key = await importJWK({ kty: "RSA", n: jwk.n, e: jwk.e }, alg);
    if (imported.size >= MAX_IMPORTED_KEYS) imported.clear();
    imported.set(slot, { n: jwk.n as string, e: jwk.e as string, key });
    return key;
  }

  async function verify(token: string): Promise<Claims> {
    // 1. The size, before anything reads the token.
    if (typeof token !== "string" || token === "" || token.length > MAX_TOKEN_BYTES) throw invalid("size");
    // A token is header.payload.signature in base64url. A string with anything else in
    // it (a space, a line break, "Bearer ") is not one, however a decoder might read it.
    if (!COMPACT.test(token) || !token.split(".").every(canonical)) throw invalid("malformed");

    // 2. The header. The algorithm is checked before any key is looked up or fetched: a
    // token that names "none", an HMAC or any other algorithm costs no request to Chabi.
    let header: { alg?: unknown; kid?: unknown; typ?: unknown };
    try {
      header = decodeProtectedHeader(token);
    } catch {
      throw invalid("malformed");
    }
    // Chabi's guard reads `typ` as a string and looks no further: absent, null or any string.
    if (header.typ !== undefined && header.typ !== null && typeof header.typ !== "string") throw invalid("malformed");
    const alg = header.alg;
    if (typeof alg !== "string" || !accepted.has(alg)) throw invalid("algorithm");
    const algorithm = alg as Algorithm;
    const kid = header.kid;
    if (typeof kid !== "string" || kid === "") throw invalid("kid");

    // 3. The key published for this key ID and this algorithm. A KeysUnavailableError
    // passes through as it is: it reports an outage, not an invalid token.
    const jwk = await cache.key(kid, algorithm);
    if (jwk === undefined) throw invalid("unknown key");

    // 4. The signature and the registered claims.
    let payload: Record<string, unknown>;
    try {
      const key = await importKey(kid, algorithm, jwk);
      const verified = await jwtVerify(token, key, {
        algorithms: [algorithm],
        issuer,
        audience,
        clockTolerance: leewaySeconds,
        // `iss` and `aud` are required by the two options above. `sub` and `exp` are looked
        // for below, in that order.
        currentDate: new Date(now()),
      });
      payload = verified.payload;
    } catch (thrown) {
      throw refusal(thrown);
    }

    // 5. The types of the claims, the subject, that it is an access token, and that it ends.
    const reason = flaw(payload);
    if (reason !== undefined) throw invalid(reason);
    if (typeof payload.exp !== "number") throw invalid("exp");

    // 6.
    return new Claims(payload);
  }

  async function authenticate(authorization: string | null | undefined): Promise<Claims> {
    const token = bearerToken(authorization);
    if (token === undefined) throw new TokenError("missing_token", "no bearer token");
    return verify(token);
  }

  return { verify, authenticate };
}
