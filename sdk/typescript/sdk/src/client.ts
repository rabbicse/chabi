/**
 * "@chabi/sdk/client": the client for a public application, one that runs on a user's
 * device (a browser, a phone, a desktop) and so cannot keep a secret. It identifies
 * itself by its client ID alone, and signs a user in with the authorization code flow
 * and PKCE (the S256 method of RFC 7636) or with the password route.
 *
 * New, not independently reviewed, not published yet.
 */
import { AuthApi } from "./api.js";
import type { Credentials, DeviceOptions, Method } from "./api.js";
import { createHttp } from "./http.js";
import { createPkce } from "./pkce.js";
import type { Pkce } from "./pkce.js";
import { Session } from "./session.js";
import type { SessionOptions } from "./session.js";
import type { Authorization, Profile, Tokens, User } from "./types.js";

export { createPkce } from "./pkce.js";
export type { Pkce } from "./pkce.js";
export { Session } from "./session.js";
export type { SessionApi, SessionOptions } from "./session.js";
export { memoryStore } from "./store.js";
export type { TokenStore } from "./store.js";
export type { Credentials, DeviceOptions } from "./api.js";

export interface ClientOptions {
  /** Where Chabi is, e.g. "https://id.example.com". `http:` only for a loopback host or with `allowInsecureHttp`. */
  baseUrl: string;
  clientId: string;
  /** The `iss` Chabi answers with. Default: `baseUrl` without trailing slashes. */
  issuer?: string;
  /** The time limit of one call. Default 10 seconds. */
  timeoutMs?: number;
  allowInsecureHttp?: boolean;
  fetch?: typeof globalThis.fetch;
}

const NO_SECRET = "client secrets belong on a server, never in code that runs on a user's device";

/**
 * Refuses a body that Chabi would read a client secret from. Go matches the members of a
 * JSON object without regard to case, by Unicode folding (so U+017F, the long s, is an
 * s); toUpperCase folds at least as much for these names.
 */
function refuseSecret(body: unknown): void {
  if (typeof body !== "object" || body === null) return;
  if (Object.keys(body).some((name) => ["CLIENT_SECRET", "CLIENTSECRET"].includes(name.toUpperCase()))) {
    throw new TypeError(`the public client does not send a client secret: ${NO_SECRET}`);
  }
}

export class PublicClient {
  /** Scheme, host and port of `baseUrl`. */
  readonly origin: string;
  readonly #api: AuthApi;
  readonly #fetch: typeof globalThis.fetch | undefined;
  readonly #allowInsecureHttp: boolean;

  /**
   * Throws a TypeError when the options hold a client secret or an Authorization header
   * under any of the names one would be passed by: this client must not be given one.
   */
  constructor(options: ClientOptions) {
    if (typeof options !== "object" || options === null) throw new TypeError("the client takes an object of options");
    for (const name of ["clientSecret", "client_secret", "authorization"]) {
      if (Object.hasOwn(options, name)) throw new TypeError(`the public client does not take ${name}: ${NO_SECRET}`);
    }
    const clientId = options.clientId;
    if (typeof clientId !== "string" || clientId === "") throw new TypeError("clientId must be a string that is not empty");
    if (typeof options.baseUrl !== "string") throw new TypeError("baseUrl must be a string");
    if (options.issuer !== undefined && (typeof options.issuer !== "string" || options.issuer === "")) {
      throw new TypeError("issuer must be a string that is not empty");
    }
    const http = createHttp({
      baseUrl: options.baseUrl,
      fetch: options.fetch,
      timeoutMs: options.timeoutMs,
      allowInsecureHttp: options.allowInsecureHttp,
    });
    this.origin = http.origin;
    this.#fetch = options.fetch;
    this.#allowInsecureHttp = options.allowInsecureHttp === true;
    const issuer = options.issuer ?? options.baseUrl.replace(/\/+$/, "");
    // The whole identification of a public application: its client ID, in the body. No header, no secret.
    this.#api = new AuthApi(http, (body) => ({ body: { ...body, client_id: clientId } }), issuer, clientId, refuseSecret);
  }

  register(input: { email: string; password: string; name?: string }): Promise<User> {
    return this.#api.register(input);
  }

  /** Rejects with MfaRequiredError when the user has MFA: finish with `loginMfa`. */
  login(input: { email: string; password: string; deviceToken?: string }): Promise<Tokens> {
    return this.#api.login(input);
  }

  /**
   * The second step. After a wrong code (`invalid_mfa_code`) the same `mfaToken` can be
   * tried again with another code. A code that was accepted has used up both: when the
   * call fails after that, for example because the answer was lost, start again with `login`.
   */
  loginMfa(input: { mfaToken: string; mfaCode: string } & DeviceOptions): Promise<Tokens> {
    return this.#api.loginMfa(input);
  }

  /** One use of a refresh token: the answer holds the next one, and a second use of this one ends the session. */
  refresh(refreshToken: string): Promise<Tokens> {
    return this.#api.refresh(refreshToken);
  }

  logout(refreshToken: string): Promise<void> {
    return this.#api.logout(refreshToken);
  }

  profile(accessToken: string): Promise<Profile> {
    return this.#api.profile(accessToken);
  }

  /** Asks for an authorization code. The answer's `state` and `iss` are checked before it is returned. */
  authorize(input: Credentials & DeviceOptions & { redirectUri: string; pkce: Pkce; scope?: string; nonce?: string }): Promise<Authorization> {
    return this.#api.authorize(input);
  }

  exchangeCode(input: { code: string; redirectUri: string; verifier: string }): Promise<Tokens> {
    return this.#api.exchangeCode(input);
  }

  /**
   * `authorize` and `exchangeCode` in one call, with a fresh PKCE pair that never leaves
   * it. Rejects with MfaRequiredError when the user has MFA: call it again with
   * `mfaToken` and `mfaCode` in place of the email and the password. After a wrong code
   * (`invalid_mfa_code`) the same `mfaToken` can be tried again with another code. A
   * failure after the code was accepted, for example in the code exchange, means starting
   * the sign-in again with the email and the password.
   */
  async signInWithPkce(input: Credentials & DeviceOptions & { redirectUri: string; scope?: string }): Promise<Tokens> {
    const pkce = await createPkce();
    const authorization = await this.#api.authorize({ ...input, pkce });
    const tokens = await this.#api.exchangeCode({ code: authorization.code, redirectUri: input.redirectUri, verifier: pkce.verifier });
    // Chabi names the device in the authorization answer, not in the token answer, and
    // shows a new device's token only once: without this it would be lost here.
    if (tokens.device === undefined && authorization.device !== undefined) tokens.device = authorization.device;
    return tokens;
  }

  /**
   * Any other route of Chabi, with the same errors. With `bearer` the call is the
   * user's. Without it, a JSON object body gets this application's `client_id`; pass
   * `identify: false` for a route that takes none (Chabi refuses a member it does not
   * know). Returns the `data` of the answer as it was received.
   */
  request<T = unknown>(method: Method, path: string, options: { body?: unknown; bearer?: string; identify?: boolean } = {}): Promise<T> {
    return this.#api.request<T>(method, path, options);
  }

  /**
   * A session that refreshes and signs out through this client. Make one and keep it for
   * as long as the user is signed in (see Session). Unless the options say otherwise its
   * `fetch` sends the access token to this client's origin only, with this client's fetch
   * and its `allowInsecureHttp`.
   */
  session(options: Omit<SessionOptions, "api"> = {}): Session {
    return new Session({
      ...options,
      api: this,
      allowedOrigins: options.allowedOrigins ?? [this.origin],
      allowInsecureHttp: options.allowInsecureHttp ?? this.#allowInsecureHttp,
      fetch: options.fetch ?? this.#fetch ?? undefined,
    });
  }
}
