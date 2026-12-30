/**
 * The operations both clients share: what each one sends to Chabi, and how each answer
 * becomes a result. Not exported from any entry.
 *
 * Chabi refuses a JSON body with a member it does not know (docs/api.md, "Requests"),
 * so every body here is built member by member and nothing an application passes in is
 * sent on as it is.
 *
 * New, not independently reviewed, not published yet.
 */
import { ChabiUnavailableError, markTokenUsedUp } from "./errors.js";
import type { ClientOptions } from "./client.js";
import { readFields, writeFields } from "./fields.js";
import { assertFunction, createHttp } from "./http.js";
import type { Http } from "./http.js";
import { randomToken, sameString } from "./pkce.js";
import type { Pkce } from "./pkce.js";
import type {
  Authorization, Introspection, InvitationAcceptance, InvitationInfo, MfaEnrollment, Profile, ProfileUpdate, SignUpField, Tokens, User, UserFieldsInput,
} from "./types.js";

/**
 * How a client says which application it is: it gets the body of a call and returns the
 * body to send, and the `Authorization` header when it has one.
 */
export type Identify = (body: Record<string, unknown>) => { body: Record<string, unknown>; authorization?: string };

/** What one call may add to the request. */
export interface CallExtra {
  headers?: Record<string, string>;
}

/** The second step: the token of the MFA error, or of the enrollment error after `beginMfaEnrollment`, with a code. */
export type SecondStep = { mfaToken: string; mfaCode: string } | { enrollmentToken: string; mfaCode: string };

export type Credentials = { email: string; password: string } | SecondStep;

export interface DeviceOptions {
  /** `device.token` of an earlier sign-in on this device. */
  deviceToken?: string;
  /** At the MFA step: let this device skip the step for as long as the tenant allows. */
  rememberDevice?: boolean;
}

export type Method = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";

// ---- what both constructors do ----

/** Checks the options both clients take. */
export function connect(options: ClientOptions): { http: Http; issuer: string; clientId: string } {
  const { baseUrl, clientId } = options;
  if (typeof clientId !== "string" || clientId === "") throw new TypeError("clientId must be a string that is not empty");
  if (typeof baseUrl !== "string") throw new TypeError("baseUrl must be a string");
  if (options.issuer !== undefined && (typeof options.issuer !== "string" || options.issuer === "")) {
    throw new TypeError("issuer must be a string that is not empty");
  }
  assertFunction(options.fetch, "fetch");
  const http = createHttp({ baseUrl, fetch: options.fetch, timeoutMs: options.timeoutMs, allowInsecureHttp: options.allowInsecureHttp });
  // Without the slashes at the end, as Chabi writes its issuer and as the verifier reads the option.
  const issuer = (options.issuer ?? baseUrl).replace(/\/+$/, "");
  if (issuer === "") throw new TypeError("issuer must be more than slashes");
  return { http, issuer, clientId };
}

/** The names Chabi reads a client secret by (the second on the single sign-on routes), and each in camelCase. */
const SECRET_NAMES: readonly string[] = ["CLIENT_SECRET", "SIGN_IN_CLIENT_SECRET", "CLIENTSECRET", "SIGNINCLIENTSECRET"];

/**
 * Whether Chabi would read a client secret from this body. Go matches the members of a
 * JSON object without regard to case, by Unicode folding (so U+017F, the long s, is an
 * s); toUpperCase folds at least as much for these names.
 */
export function namesClientSecret(body: unknown): boolean {
  if (typeof body !== "object" || body === null) return false;
  return Object.keys(body).some((name) => SECRET_NAMES.includes(name.toUpperCase()));
}

// ---- answers ----

/**
 * The error for an answer that is not the documented shape. It names the member, which
 * is a name from this file. It never holds the answer or a value from it: an answer of
 * the wrong shape can still hold a token.
 */
export function invalid(member: string): ChabiUnavailableError {
  return new ChabiUnavailableError("invalid_response", `the answer is not the documented shape: ${member} is missing or of the wrong type`);
}

export function objectOf(value: unknown, what: string): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw invalid(what);
  return value as Record<string, unknown>;
}

/** A member that has to be there: a string that is not empty. */
export function text(raw: Record<string, unknown>, name: string): string {
  const value = raw[name];
  if (typeof value !== "string" || value === "") throw invalid(name);
  return value;
}

/** A member that may be absent (or null, or empty), and is a string when it is there. */
export function optionalText(raw: Record<string, unknown>, name: string): string | undefined {
  const value = raw[name];
  if (value === undefined || value === null || value === "") return undefined;
  if (typeof value !== "string") throw invalid(name);
  return value;
}

function isCount(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value) && value >= 0;
}

function optionalCount(raw: Record<string, unknown>, name: string): number | undefined {
  const value = raw[name];
  if (value === undefined || value === null) return undefined;
  if (!isCount(value)) throw invalid(name);
  return value;
}

/** A list of strings; absent or null is the empty list. */
export function texts(raw: Record<string, unknown>, name: string): string[] {
  const value = raw[name];
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value) || value.some((item) => typeof item !== "string")) throw invalid(name);
  return [...(value as string[])];
}

function deviceOf(raw: Record<string, unknown>): { id: string; token?: string } | undefined {
  if (raw["device"] === undefined || raw["device"] === null) return undefined;
  const from = objectOf(raw["device"], "device");
  const device: { id: string; token?: string } = { id: text(from, "id") };
  const token = optionalText(from, "token");
  if (token !== undefined) device.token = token;
  return device;
}

export function toUser(answer: unknown): User {
  const raw = objectOf(answer, "the user");
  const fields = readFields(raw["fields"]);
  if (fields === undefined) throw invalid("fields");
  return {
    id: text(raw, "id"),
    email: text(raw, "email"),
    name: optionalText(raw, "name") ?? "",
    emailVerified: raw["email_verified"] === true,
    fields,
    raw,
  };
}

export function toProfile(answer: unknown): Profile {
  const user = toUser(answer);
  return { ...user, roles: texts(user.raw, "roles"), permissions: texts(user.raw, "permissions") };
}

export function toSignUpFields(answer: unknown): SignUpField[] {
  if (!Array.isArray(answer)) throw invalid("the list");
  return answer.map((entry) => {
    const raw = objectOf(entry, "the field");
    const maxLength = optionalCount(raw, "max_length");
    if (maxLength === undefined) throw invalid("max_length");
    const requiredAtSignUp = raw["required_at_sign_up"];
    // A form that takes a missing one for "no" would leave out what Chabi then asks for.
    if (typeof requiredAtSignUp !== "boolean") throw invalid("required_at_sign_up");
    return { name: text(raw, "name"), label: text(raw, "label"), type: text(raw, "type"), options: texts(raw, "options"), maxLength, requiredAtSignUp, raw };
  });
}

/** `now` is the client's clock, in milliseconds, when the answer arrived. */
export function toTokens(answer: unknown, now: number): Tokens {
  const raw = objectOf(answer, "the tokens");
  const accessToken = text(raw, "access_token");
  const expiresIn = raw["expires_in"];
  if (!isCount(expiresIn)) throw invalid("expires_in");
  // Every caller uses the access token as a bearer token, so one of another kind is not accepted as one.
  const tokenType = optionalText(raw, "token_type");
  if (tokenType !== undefined && tokenType.toLowerCase() !== "bearer") throw invalid("token_type");

  const tokens: Tokens = { accessToken, tokenType: "Bearer", expiresIn, expiresAt: now + expiresIn * 1000, raw };
  const refreshToken = optionalText(raw, "refresh_token");
  if (refreshToken !== undefined) tokens.refreshToken = refreshToken;
  const refreshExpiresIn = optionalCount(raw, "refresh_expires_in");
  if (refreshExpiresIn !== undefined) tokens.refreshExpiresIn = refreshExpiresIn;
  const sessionId = optionalText(raw, "session_id");
  if (sessionId !== undefined) tokens.sessionId = sessionId;
  const scope = optionalText(raw, "scope");
  if (scope !== undefined) tokens.scope = scope;
  const idToken = optionalText(raw, "id_token");
  if (idToken !== undefined) tokens.idToken = idToken;
  const device = deviceOf(raw);
  if (device !== undefined) tokens.device = device;
  if (raw["user"] !== undefined && raw["user"] !== null) tokens.user = toUser(raw["user"]);
  if (raw["recovery_codes"] !== undefined && raw["recovery_codes"] !== null) tokens.recoveryCodes = texts(raw, "recovery_codes");
  return tokens;
}

export function toInvitationInfo(answer: unknown): InvitationInfo {
  const raw = objectOf(answer, "the invitation");
  return {
    tenantName: text(raw, "tenant_name"),
    email: text(raw, "email"),
    name: optionalText(raw, "name") ?? "",
    expiresAt: text(raw, "expires_at"),
    raw,
  };
}

export function toMfaEnrollment(answer: unknown): MfaEnrollment {
  const raw = objectOf(answer, "the enrollment");
  return {
    secret: text(raw, "secret"),
    otpauthUri: text(raw, "otpauth_uri"),
    expiresIn: optionalCount(raw, "expires_in") ?? 0,
    raw,
  };
}

export function toAuthorization(answer: unknown): Authorization {
  const raw = objectOf(answer, "the authorization");
  const authorization: Authorization = {
    code: text(raw, "code"),
    state: text(raw, "state"),
    redirectUri: optionalText(raw, "redirect_uri") ?? "",
    redirectTo: optionalText(raw, "redirect_to") ?? "",
    expiresIn: optionalCount(raw, "expires_in") ?? 0,
    iss: text(raw, "iss"),
    raw,
  };
  const device = deviceOf(raw);
  if (device !== undefined) authorization.device = device;
  if (raw["recovery_codes"] !== undefined && raw["recovery_codes"] !== null) authorization.recoveryCodes = texts(raw, "recovery_codes");
  return authorization;
}

export function toIntrospection(answer: unknown): Introspection {
  const raw = objectOf(answer, "the introspection");
  if (typeof raw["active"] !== "boolean") throw invalid("active");
  const result: Introspection = { active: raw["active"], roles: texts(raw, "roles"), permissions: texts(raw, "permissions"), raw };
  const sub = optionalText(raw, "sub");
  if (sub !== undefined) result.sub = sub;
  const tid = optionalText(raw, "tid");
  if (tid !== undefined) result.tid = tid;
  const clientId = optionalText(raw, "client_id");
  if (clientId !== undefined) result.clientId = clientId;
  const sid = optionalText(raw, "sid");
  if (sid !== undefined) result.sid = sid;
  const email = optionalText(raw, "email");
  if (email !== undefined) result.email = email;
  const iss = optionalText(raw, "iss");
  if (iss !== undefined) result.iss = iss;
  const exp = optionalCount(raw, "exp");
  if (exp !== undefined) result.exp = exp;
  const iat = optionalCount(raw, "iat");
  if (iat !== undefined) result.iat = iat;
  return result;
}

// ---- what the application passed in ----
// These errors name the argument and never its value.

export function need(value: unknown, name: string): string {
  if (typeof value !== "string" || value === "") throw new TypeError(`${name} must be a string that is not empty`);
  return value;
}

/** Sets `body[member]` when the application gave the option. */
export function putText(body: Record<string, unknown>, member: string, value: unknown, name: string): void {
  if (value === undefined) return;
  if (typeof value !== "string") throw new TypeError(`${name} must be a string`);
  body[member] = value;
}

export function putFlag(body: Record<string, unknown>, member: string, value: unknown, name: string): void {
  if (value === undefined) return;
  if (typeof value !== "boolean") throw new TypeError(`${name} must be true or false`);
  body[member] = value;
}

export function putFields(body: Record<string, unknown>, given: unknown): void {
  const fields = given === undefined ? undefined : writeFields(given);
  if (fields !== undefined) body["fields"] = fields;
}

export function input(value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null) throw new TypeError("the call takes an object");
  return value as Record<string, unknown>;
}

/** Puts the token of the second step and the code into `body`. Both tokens at once are for Chabi to refuse. */
function putSecondStep(body: Record<string, unknown>, from: Record<string, unknown>): void {
  if (from["enrollmentToken"] !== undefined) body["enrollment_token"] = need(from["enrollmentToken"], "enrollmentToken");
  if (from["mfaToken"] !== undefined || from["enrollmentToken"] === undefined) body["mfa_token"] = need(from["mfaToken"], "mfaToken");
  body["mfa_code"] = need(from["mfaCode"], "mfaCode");
}

// ---- the routes ----

export type Route = readonly [method: Method, path: string];

const route = (method: Method, path: string): Route => Object.freeze([method, path] as const);

const REGISTER = route("POST", "/api/v1/auth/register");
const INSPECT_INVITATION = route("POST", "/api/v1/auth/invitations/inspect");
const ACCEPT_INVITATION = route("POST", "/api/v1/auth/invitations/accept");
const LOGIN = route("POST", "/api/v1/auth/login");
const LOGIN_MFA = route("POST", "/api/v1/auth/login/mfa");
const ENROLL = route("POST", "/api/v1/auth/login/mfa/enroll");
const REFRESH = route("POST", "/api/v1/auth/refresh");
const LOGOUT = route("POST", "/api/v1/auth/logout");
const PROFILE = route("GET", "/api/v1/users/me");
const UPDATE_PROFILE = route("PATCH", "/api/v1/users/me");
const SIGN_UP_FIELDS = route("GET", "/api/v1/auth/sign-up-fields");
const INTROSPECT = route("POST", "/api/v1/auth/introspect");
const AUTHORIZE = route("POST", "/api/v1/oauth/authorize");
const TOKEN = route("POST", "/api/v1/oauth/token");

// The operations on groups: groups.ts puts the IDs in.
export const CREATE_GROUP = route("POST", "/api/v1/tenants/{tenant_id}/groups");
export const LIST_GROUPS = route("GET", "/api/v1/tenants/{tenant_id}/groups");
export const GET_GROUP = route("GET", "/api/v1/tenants/{tenant_id}/groups/{id}");
export const UPDATE_GROUP = route("PATCH", "/api/v1/tenants/{tenant_id}/groups/{id}");
export const DELETE_GROUP = route("DELETE", "/api/v1/tenants/{tenant_id}/groups/{id}");
export const LIST_GROUP_ROLES = route("GET", "/api/v1/tenants/{tenant_id}/groups/{id}/roles");
export const ASSIGN_GROUP_ROLE = route("PUT", "/api/v1/tenants/{tenant_id}/groups/{id}/roles/{role_id}");
export const UNASSIGN_GROUP_ROLE = route("DELETE", "/api/v1/tenants/{tenant_id}/groups/{id}/roles/{role_id}");
export const LIST_GROUP_MEMBERS = route("GET", "/api/v1/tenants/{tenant_id}/groups/{id}/members");
export const ADD_GROUP_MEMBER = route("PUT", "/api/v1/tenants/{tenant_id}/groups/{id}/members/{user_id}");
export const REMOVE_GROUP_MEMBER = route("DELETE", "/api/v1/tenants/{tenant_id}/groups/{id}/members/{user_id}");
export const LIST_USER_GROUPS = route("GET", "/api/v1/tenants/{tenant_id}/users/{id}/groups");

// The administrator's operations on invitations, for invitations.ts.
export const CREATE_INVITATION = route("POST", "/api/v1/tenants/{tenant_id}/invitations");
export const LIST_INVITATIONS = route("GET", "/api/v1/tenants/{tenant_id}/invitations");
export const GET_INVITATION = route("GET", "/api/v1/tenants/{tenant_id}/invitations/{id}");
export const REVOKE_INVITATION = route("DELETE", "/api/v1/tenants/{tenant_id}/invitations/{id}");
export const RESEND_INVITATION = route("POST", "/api/v1/tenants/{tenant_id}/invitations/{id}/resend");

/** Every route an operation calls (`request` takes its own). A test looks each one up in src/api/openapi.yaml. */
export const ROUTES: readonly Route[] = Object.freeze([
  REGISTER, LOGIN, LOGIN_MFA, ENROLL, REFRESH, LOGOUT, PROFILE, UPDATE_PROFILE, SIGN_UP_FIELDS, INTROSPECT, AUTHORIZE, TOKEN,
  CREATE_GROUP, LIST_GROUPS, GET_GROUP, UPDATE_GROUP, DELETE_GROUP, LIST_GROUP_ROLES, ASSIGN_GROUP_ROLE,
  UNASSIGN_GROUP_ROLE, LIST_GROUP_MEMBERS, ADD_GROUP_MEMBER, REMOVE_GROUP_MEMBER, LIST_USER_GROUPS,
  INSPECT_INVITATION, ACCEPT_INVITATION, CREATE_INVITATION, LIST_INVITATIONS, GET_INVITATION, REVOKE_INVITATION, RESEND_INVITATION,
]);

export class AuthApi {
  readonly #http: Http;
  readonly #identify: Identify;
  readonly #issuer: string;
  readonly #clientId: string;
  readonly #checkBody: ((body: unknown) => void) | undefined;

  /**
   * `clientId` is what the authorization request names: that request identifies the
   * application by `client_id` in its body for every kind of application, and does not
   * read an `Authorization` header (src/internal/httpapi/handlers_oauth.go, authorize).
   *
   * `checkBody` gets the body of every `request`, read back from the very text that is
   * about to be sent, and throws to refuse it.
   */
  constructor(http: Http, identify: Identify, issuer: string, clientId: string, checkBody?: (body: unknown) => void) {
    this.#http = http;
    this.#identify = identify;
    this.#issuer = issuer;
    this.#clientId = clientId;
    this.#checkBody = checkBody;
  }

  /** A JSON call that carries the application's identification. */
  #post<T>(route: Route, body: Record<string, unknown>, extra: CallExtra | undefined): Promise<T> {
    const identified = this.#identify(body);
    return this.#http.call<T>(...route, { body: identified.body, authorization: identified.authorization, headers: extra?.headers });
  }

  async register(given: { email: string; password: string; name?: string; fields?: UserFieldsInput }, extra?: CallExtra): Promise<User> {
    const from = input(given);
    const body: Record<string, unknown> = { email: need(from["email"], "email"), password: need(from["password"], "password") };
    putText(body, "name", from["name"], "name");
    putFields(body, from["fields"]);
    return toUser(await this.#post(REGISTER, body, extra));
  }

  async inspectInvitation(token: string, extra?: CallExtra): Promise<InvitationInfo> {
    return toInvitationInfo(await this.#post(INSPECT_INVITATION, { token: need(token, "token") }, extra));
  }

  async acceptInvitation(given: InvitationAcceptance, extra?: CallExtra): Promise<User> {
    const from = input(given);
    const body: Record<string, unknown> = { token: need(from["token"], "token"), password: need(from["password"], "password") };
    putText(body, "name", from["name"], "name");
    putFields(body, from["fields"]);
    return toUser(await this.#post(ACCEPT_INVITATION, body, extra));
  }

  async login(given: { email: string; password: string; deviceToken?: string }, extra?: CallExtra): Promise<Tokens> {
    const from = input(given);
    const body: Record<string, unknown> = { email: need(from["email"], "email"), password: need(from["password"], "password") };
    putText(body, "device_token", from["deviceToken"], "deviceToken");
    return toTokens(await this.#post(LOGIN, body, extra), Date.now());
  }

  async beginMfaEnrollment(given: { enrollmentToken: string }, extra?: CallExtra): Promise<MfaEnrollment> {
    const body = { enrollment_token: need(input(given)["enrollmentToken"], "enrollmentToken") };
    return toMfaEnrollment(await this.#post(ENROLL, body, extra));
  }

  async loginMfa(given: SecondStep & DeviceOptions, extra?: CallExtra): Promise<Tokens> {
    const from = input(given);
    const body: Record<string, unknown> = {};
    putSecondStep(body, from);
    putText(body, "device_token", from["deviceToken"], "deviceToken");
    putFlag(body, "remember_device", from["rememberDevice"], "rememberDevice");
    return toTokens(await this.#post(LOGIN_MFA, body, extra), Date.now());
  }

  async refresh(refreshToken: string, extra?: CallExtra): Promise<Tokens> {
    const body = { refresh_token: need(refreshToken, "refreshToken") };
    const answer = await this.#post(REFRESH, body, extra);
    try {
      return toTokens(answer, Date.now());
    } catch (error) {
      // A 200 with data in the envelope is Chabi's, and says that the token is used up,
      // also when there are no tokens in it.
      if (typeof answer === "object" && answer !== null && !Array.isArray(answer)) markTokenUsedUp(error);
      throw error;
    }
  }

  async logout(refreshToken: string, extra?: CallExtra): Promise<void> {
    await this.#post(LOGOUT, { refresh_token: need(refreshToken, "refreshToken") }, extra);
  }

  async profile(accessToken: string, extra?: CallExtra): Promise<Profile> {
    return toProfile(await this.#http.call(...PROFILE, { bearer: need(accessToken, "accessToken"), headers: extra?.headers }));
  }

  async updateProfile(accessToken: string, given: ProfileUpdate, extra?: CallExtra): Promise<Profile> {
    const bearer = need(accessToken, "accessToken");
    const from = input(given);
    const body: Record<string, unknown> = {};
    putText(body, "name", from["name"], "name");
    putFields(body, from["fields"]);
    return toProfile(await this.#http.call(...UPDATE_PROFILE, { body, bearer, headers: extra?.headers }));
  }

  async signUpFields(extra?: CallExtra): Promise<SignUpField[]> {
    // A GET has no body, so what would be in one goes into the query: the client ID of a public
    // application. A confidential one is in the header, and never in a URL.
    const query = new URLSearchParams(this.#identify({}).body as Record<string, string>).toString();
    const [method, path] = SIGN_UP_FIELDS;
    return toSignUpFields(await this.request(method, query === "" ? path : `${path}?${query}`, {}, extra));
  }

  /**
   * Asks for an authorization code. The `state` is made here, and the answer is refused
   * (`invalid_response`) unless it repeats that `state` and names this client's issuer:
   * an answer that fails either is not the answer to this request, and its code must not
   * be exchanged.
   */
  async authorize(
    given: Credentials & DeviceOptions & { redirectUri: string; pkce: Pkce; scope?: string; nonce?: string },
    extra?: CallExtra,
  ): Promise<Authorization> {
    const from = input(given);
    if (typeof from["pkce"] !== "object" || from["pkce"] === null) throw new TypeError("pkce must be the pair that createPkce made");
    const pkce = input(from["pkce"]);
    if (pkce["method"] !== "S256") throw new TypeError("pkce.method must be S256");
    const state = randomToken(16);
    const body: Record<string, unknown> = {
      client_id: this.#clientId,
      redirect_uri: need(from["redirectUri"], "redirectUri"),
      response_type: "code",
      state,
      code_challenge: need(pkce["challenge"], "pkce.challenge"),
      code_challenge_method: "S256",
    };
    putText(body, "scope", from["scope"], "scope");
    putText(body, "nonce", from["nonce"], "nonce");
    putText(body, "device_token", from["deviceToken"], "deviceToken");
    putFlag(body, "remember_device", from["rememberDevice"], "rememberDevice");
    // Chabi refuses a request that mixes the two steps, so the second step goes without the password.
    if (from["mfaToken"] !== undefined || from["enrollmentToken"] !== undefined || from["mfaCode"] !== undefined) {
      putSecondStep(body, from);
    } else {
      body["email"] = need(from["email"], "email");
      body["password"] = need(from["password"], "password");
    }

    // No #identify: a secret is not sent to a route that does not read it.
    const answer = toAuthorization(await this.#http.call(...AUTHORIZE, { body, headers: extra?.headers }));
    if (!sameString(answer.state, state)) {
      throw new ChabiUnavailableError("invalid_response", `POST ${AUTHORIZE[1]}: the state of the answer is not the state of the request`);
    }
    if (!sameString(answer.iss, this.#issuer)) {
      throw new ChabiUnavailableError("invalid_response", `POST ${AUTHORIZE[1]}: the answer is from another issuer`);
    }
    return answer;
  }

  async exchangeCode(given: { code: string; redirectUri: string; verifier: string }, extra?: CallExtra): Promise<Tokens> {
    const from = input(given);
    const body = {
      grant_type: "authorization_code",
      code: need(from["code"], "code"),
      redirect_uri: need(from["redirectUri"], "redirectUri"),
      code_verifier: need(from["verifier"], "verifier"),
    };
    return this.#token(body, extra);
  }

  clientCredentials(extra?: CallExtra): Promise<Tokens> {
    return this.#token({ grant_type: "client_credentials" }, extra);
  }

  async introspect(token: string, extra?: CallExtra): Promise<Introspection> {
    return toIntrospection(await this.#post(INTROSPECT, { token: need(token, "token") }, extra));
  }

  async #token(body: Record<string, string>, extra: CallExtra | undefined): Promise<Tokens> {
    const identified = this.#identify(body);
    const form: Record<string, string> = {};
    for (const [name, value] of Object.entries(identified.body)) form[name] = String(value);
    const answer = await this.#http.call(...TOKEN, { form, authorization: identified.authorization, headers: extra?.headers });
    return toTokens(answer, Date.now());
  }

  /**
   * Any other route that answers in the envelope. With `bearer` the call is the user's;
   * without it, it carries the application's identification, unless `identify` is false.
   */
  async request<T>(
    method: Method,
    path: string,
    options: { body?: unknown; bearer?: string; identify?: boolean } = {},
    extra?: CallExtra,
  ): Promise<T> {
    if (!["GET", "POST", "PUT", "PATCH", "DELETE"].includes(method)) throw new TypeError("the method must be GET, POST, PUT, PATCH or DELETE");
    const { body, bearer } = input(options) as { body?: unknown; bearer?: string };
    if (bearer !== undefined) need(bearer, "bearer");
    // The application's object is turned into JSON once, here. From then on only the text
    // counts: a toJSON or a getter cannot show one body to the check and send another.
    let json: string | undefined;
    if (body !== undefined) {
      json = JSON.stringify(body) as string | undefined;
      if (json === undefined) throw new TypeError("the body has no JSON form");
    }
    let authorization: string | undefined;
    if (bearer === undefined && options.identify !== false) {
      const read: unknown = json === undefined ? undefined : JSON.parse(json);
      const plain = typeof read === "object" && read !== null && !Array.isArray(read);
      const identified = this.#identify(plain ? (read as Record<string, unknown>) : {});
      if (plain) json = JSON.stringify(identified.body);
      authorization = identified.authorization;
    }
    if (json !== undefined) this.#checkBody?.(JSON.parse(json));
    return this.#http.call<T>(method, path, { json, bearer, authorization, headers: extra?.headers });
  }
}
