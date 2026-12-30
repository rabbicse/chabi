/**
 * "@chabi/sdk/client": the client for a public application, one that runs on a user's
 * device (a browser, a phone, a desktop) and so cannot keep a secret. It identifies
 * itself by its client ID alone, and signs a user in with the authorization code flow
 * and PKCE (the S256 method of RFC 7636) or with the password route.
 *
 * New, not independently reviewed, not published yet.
 */
import { AuthApi, connect, namesClientSecret } from "./api.js";
import type { Credentials, DeviceOptions, Method, SecondStep } from "./api.js";
import { createPkce } from "./pkce.js";
import type { Pkce } from "./pkce.js";
import { Session } from "./session.js";
import type { SessionOptions } from "./session.js";
import type {
  Authorization, InvitationAcceptance, InvitationInfo, MfaEnrollment, Profile, ProfileUpdate, SignUpField, Tokens, User, UserFieldsInput,
} from "./types.js";

export { createPkce } from "./pkce.js";
export type { Pkce } from "./pkce.js";
export { Session } from "./session.js";
export type { SessionApi, SessionOptions } from "./session.js";
export { memoryStore } from "./store.js";
export type { TokenStore } from "./store.js";
export type { Credentials, DeviceOptions, SecondStep } from "./api.js";

export interface ClientOptions {
  /** Where Chabi is, e.g. "https://id.example.com". `http:` only for a loopback host or with `allowInsecureHttp`. */
  baseUrl: string;
  clientId: string;
  /** The `iss` Chabi answers with. Trailing slashes are dropped. Default: `baseUrl`. */
  issuer?: string;
  /** The time limit of one call, in milliseconds: a number above 0. Default 10000. */
  timeoutMs?: number;
  allowInsecureHttp?: boolean;
  fetch?: typeof globalThis.fetch;
}

const NO_SECRET = "client secrets belong on a server, never in code that runs on a user's device";

/** Refuses a body that Chabi would read a client secret from. */
function refuseSecret(body: unknown): void {
  if (namesClientSecret(body)) throw new TypeError(`the public client does not send a client secret: ${NO_SECRET}`);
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
    const { http, issuer, clientId } = connect(options);
    this.origin = http.origin;
    this.#fetch = options.fetch;
    this.#allowInsecureHttp = options.allowInsecureHttp === true;
    // The whole identification of a public application: its client ID, in the body. No header, no secret.
    this.#api = new AuthApi(http, (body) => ({ body: { ...body, client_id: clientId } }), issuer, clientId, refuseSecret);
  }

  /**
   * Makes an account. `fields` has the values of the tenant's user fields: `signUpFields` says
   * which there are, and which a registration needs. A number that JSON does not carry exactly
   * is a TypeError before anything is sent; every other rule is Chabi's (`validation_failed`,
   * with `fields.<name>` in `details`).
   */
  register(input: { email: string; password: string; name?: string; fields?: UserFieldsInput }): Promise<User> {
    return this.#api.register(input);
  }

  /**
   * What an invitation is for, so that a page can greet the person. It does not use the token
   * up. Every token that is no good is `invalid_verification_token`, whatever is wrong with it.
   *
   * The token is a secret: whoever has it can create the account. Take it out of the address
   * bar, and load nothing from others on the page that gets it.
   */
  inspectInvitation(token: string): Promise<InvitationInfo> {
    return this.#api.inspectInvitation(token);
  }

  /**
   * Makes the account of an invitation, with the address, the roles, the groups and the field
   * values that are in it, also while the tenant has closed sign-up. It does not sign the user
   * in. A refused password, name or value (`validation_failed`) does not use the token up.
   */
  acceptInvitation(input: InvitationAcceptance): Promise<User> {
    return this.#api.acceptInvitation(input);
  }

  /**
   * Rejects with MfaRequiredError when the user has MFA: finish with `loginMfa`. Rejects
   * with MfaEnrollmentRequiredError when the tenant requires MFA and the user has none:
   * call `beginMfaEnrollment`, then `loginMfa`.
   */
  login(input: { email: string; password: string; deviceToken?: string }): Promise<Tokens> {
    return this.#api.login(input);
  }

  /**
   * The second step. After a wrong code (`invalid_mfa_code`) the same `mfaToken` can be
   * tried again with another code. A code that was accepted has used up both: when the
   * call fails after that, for example because the answer was lost, start again with `login`.
   */
  loginMfa(input: SecondStep & DeviceOptions): Promise<Tokens> {
    return this.#api.loginMfa(input);
  }

  /**
   * Sets up an authenticator app for a sign-in that was answered with
   * MfaEnrollmentRequiredError. It opens no session: send the app's first code with the
   * same `enrollmentToken` to `loginMfa`, `authorize` or `signInWithPkce`, whose result
   * then has the `recoveryCodes`. Calling it again replaces the key that is waiting.
   */
  beginMfaEnrollment(input: { enrollmentToken: string }): Promise<MfaEnrollment> {
    return this.#api.beginMfaEnrollment(input);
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

  /**
   * Changes the user's own name, values of user fields, or both, and gives the profile after
   * it. What is left out keeps its value, and `null` clears a field. Users can set the fields
   * that are theirs to edit; any other is refused as one that does not exist.
   */
  updateProfile(accessToken: string, input: ProfileUpdate): Promise<Profile> {
    return this.#api.updateProfile(accessToken, input);
  }

  /** The user fields that a sign-up form asks for, oldest first. They are the same while the tenant has closed sign-up. */
  signUpFields(): Promise<SignUpField[]> {
    return this.#api.signUpFields();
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
   *
   * With MfaEnrollmentRequiredError, call `beginMfaEnrollment` and then this with
   * `enrollmentToken` and `mfaCode`: the tokens then have the `recoveryCodes`. When the
   * call fails after the code was accepted (the `state` or `iss` check, or the code
   * exchange), MFA is on and these codes are lost: the user signs in with the app and
   * makes new ones.
   */
  async signInWithPkce(input: Credentials & DeviceOptions & { redirectUri: string; scope?: string }): Promise<Tokens> {
    const pkce = await createPkce();
    const authorization = await this.#api.authorize({ ...input, pkce });
    const tokens = await this.#api.exchangeCode({ code: authorization.code, redirectUri: input.redirectUri, verifier: pkce.verifier });
    // Chabi names the device in the authorization answer, not in the token answer, and
    // shows a new device's token only once: without this it would be lost here.
    if (tokens.device === undefined && authorization.device !== undefined) tokens.device = authorization.device;
    // The recovery codes are in the authorization answer only, too.
    if (authorization.recoveryCodes !== undefined) tokens.recoveryCodes = authorization.recoveryCodes;
    return tokens;
  }

  /**
   * Any other route of Chabi, with the same errors. With `bearer` the call is the
   * user's. Without it, a JSON object body gets this application's `client_id`; pass
   * `identify: false` for a route that takes none (Chabi refuses a member it does not
   * know). Returns the `data` of the answer as it was received.
   *
   * - **Only `data`, not `meta`.** A list comes one page at a time, and `total` and
   *   `next_cursor` are in `meta`: a longer list is cut at the page size without a sign.
   *   Ask with `?limit=&offset=` (at most 100 at a time) until a page has fewer entries
   *   than its limit.
   * - **Only routes that answer in Chabi's envelope.** One that does not, such as
   *   `/api/v1/oauth/userinfo`, `/readyz` or a metadata document, fails with
   *   `invalid_response`: call it with `fetch`.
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
      fetch: options.fetch ?? this.#fetch,
    });
  }
}
