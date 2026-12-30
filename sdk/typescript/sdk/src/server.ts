/**
 * "@chabi/sdk/server": the client for a confidential application, one that runs on a
 * server and holds a client secret. It identifies itself with HTTP Basic, and can also
 * ask Chabi for the live state of a token and for a token of its own. RefreshGate is for
 * such a server when it holds the sessions of many users.
 *
 * It must not run in a browser: a bundle made for one gets server.browser.ts in place of
 * this file, and the constructor refuses a page that got this one all the same.
 *
 * New, not independently reviewed, not published yet.
 */
import {
  ADD_GROUP_MEMBER, ASSIGN_GROUP_ROLE, AuthApi, CREATE_GROUP, CREATE_INVITATION, DELETE_GROUP, GET_GROUP, GET_INVITATION, LIST_GROUPS,
  LIST_GROUP_MEMBERS, LIST_GROUP_ROLES, LIST_INVITATIONS, LIST_USER_GROUPS, REMOVE_GROUP_MEMBER, RESEND_INVITATION,
  REVOKE_INVITATION, UNASSIGN_GROUP_ROLE, UPDATE_GROUP, connect, namesClientSecret, toUser,
} from "./api.js";
import type { CallExtra, Credentials, DeviceOptions, Method, SecondStep } from "./api.js";
import type { ClientOptions } from "./client.js";
import { changedGroup, manage, newGroup, toGroup, toList, toRole } from "./groups.js";
import { assertHeader } from "./http.js";
import { newInvitation, sending, toInvitation, toSentInvitation } from "./invitations.js";
import type { Pkce } from "./pkce.js";
import type {
  Authorization, Group, GroupInput, GroupUpdate, Introspection, Invitation, InvitationAcceptance, InvitationInfo, InvitationInput, InvitationPage,
  InvitationSending, MfaEnrollment, Page, Profile, ProfileUpdate, Role, SentInvitation, SignUpField, Tokens, User,
  UserFieldsInput,
} from "./types.js";
import { VERSION } from "./version.js";

export { RefreshGate } from "./refresh-gate.js";
export type { RefreshCall, RefreshGateOptions } from "./refresh-gate.js";

export interface ServerOptions extends ClientOptions {
  /** The secret Chabi gave when the application was made. Take it from the server's configuration, never from code. */
  clientSecret: string;
}

/**
 * The user a call is made for, as the application's own server saw them. Chabi keeps the
 * address and the agent in its audit log and with the session, and limits sign-ins per
 * address.
 */
export interface Forwarded {
  /**
   * The user's address: one IPv4 or IPv6 address, with no port and no zone. Chabi uses it
   * only with `CHABI_TRUST_PROXY_HEADERS=true`; otherwise it sees this server's address.
   * Take it from the connection or from a proxy you run: what a user can write into a
   * header is not an address to pass on.
   */
  ip?: string;
  /** The user's `User-Agent` header. Cut to 512 characters. */
  userAgent?: string;
}

/** What each call takes as its last argument. */
interface Call {
  forwarded?: Forwarded;
}

const MAX_AGENT_LENGTH = 512;

const OWN_AGENT = `chabi-sdk-typescript/${VERSION}`;

/**
 * Refuses a text that would reach Chabi through HTTP Basic as another one, or not at all.
 * Chabi decodes the header, reads it as UTF-8 and splits it at the first colon
 * (src/internal/httpapi/api.go, client), with no percent-decoding. So everything arrives
 * as it is but a lone surrogate, which UTF-8 cannot hold. Control characters are refused
 * too: RFC 7617 does not allow them, and the usual one is a line break read from a file.
 */
function assertBasic(value: unknown, name: string): asserts value is string {
  if (typeof value !== "string" || value === "") throw new TypeError(`${name} must be a string that is not empty`);
  if (/[\p{Cc}\p{Cs}]/u.test(value)) {
    throw new TypeError(`${name} holds a character that cannot be sent (a line break, another control character or half of a surrogate pair)`);
  }
}

function basic(clientId: string, clientSecret: string): string {
  let bytes = "";
  for (const byte of new TextEncoder().encode(`${clientId}:${clientSecret}`)) bytes += String.fromCharCode(byte);
  return `Basic ${btoa(bytes)}`;
}

function isAddress(value: string): boolean {
  if (/^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?!$)|$)){4}$/.test(value)) return true;
  // The platform's own parser, for a text that cannot be anything but the inside of the brackets.
  return /^[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*$/.test(value) && URL.canParse(`http://[${value}]/`);
}

/** The headers a call adds. The errors name the option and never its value, which a user wrote. */
function extraOf(call: Call | undefined): CallExtra {
  const headers: Record<string, string> = { "User-Agent": OWN_AGENT };
  const forwarded: unknown = call?.forwarded;
  if (forwarded === undefined) return { headers };
  if (typeof forwarded !== "object" || forwarded === null) throw new TypeError("forwarded must be an object with ip and userAgent");
  const { ip, userAgent } = forwarded as { ip?: unknown; userAgent?: unknown };
  if (ip !== undefined) {
    // Chabi reads what follows the last comma and passes over what is not an address, so it
    // would take a list, or a text that is not one, for another address without a word.
    if (typeof ip !== "string" || !isAddress(ip)) throw new TypeError("forwarded.ip must be one IPv4 or IPv6 address, with no port and no zone");
    headers["X-Forwarded-For"] = ip;
  }
  if (userAgent !== undefined && userAgent !== "") {
    assertHeader("User-Agent", userAgent); // all of it, not only the part that is sent
    headers["User-Agent"] = (userAgent as string).slice(0, MAX_AGENT_LENGTH);
  }
  return { headers };
}

/**
 * One for the whole server: it keeps nothing about a user. The client ID and the secret go
 * as HTTP Basic with every call but `profile`, `updateProfile`, `authorize`, the methods of an
 * administrator, and `request` with `bearer` or with `identify: false`, and the secret goes
 * nowhere else.
 *
 * The methods for groups, and those that create, list, get, resend and revoke invitations, are
 * an administrator's. `bearer` is the access token of one, or Chabi's root key: whoever has
 * either controls the tenant, or all of Chabi, so it must not leave the server either. They
 * give the `data` of an answer only, without its `ETag`.
 *
 * The last argument of a call takes `forwarded`, the address and the agent of the user it
 * is made for. Without it Chabi sees this server's address and the SDK's name.
 *
 * It belongs on a server and nowhere else: whoever has the program has the secret. The
 * constructor refuses a page of a browser, and only that. It does not notice a web worker,
 * a service worker or a mobile app, so keep this entry out of those yourself.
 */
export class ConfidentialClient {
  readonly #api: AuthApi;
  readonly #baseUrl: string;
  readonly #clientId: string;
  readonly #clientSecret: string;

  /**
   * Throws in a page of a browser, and a TypeError when the client ID or the secret is
   * missing or cannot be sent as it is: an ID with a colon, or either with a control
   * character.
   */
  constructor(options: ServerOptions) {
    // Both: Deno had a `window` for years. Node.js, Bun and workers have neither.
    if (typeof window !== "undefined" && typeof document !== "undefined") {
      throw new Error("@chabi/sdk/server holds a client secret and must not run in a browser");
    }
    if (typeof options !== "object" || options === null) throw new TypeError("the client takes an object of options");
    const { http, issuer, clientId } = connect(options);
    const clientSecret: unknown = options.clientSecret;
    assertBasic(clientId, "clientId");
    if (clientId.includes(":")) throw new TypeError("clientId must not hold a colon: HTTP Basic ends the client ID there");
    assertBasic(clientSecret, "clientSecret");
    this.#baseUrl = options.baseUrl;
    this.#clientId = clientId;
    this.#clientSecret = clientSecret;
    this.#api = new AuthApi(
      http,
      (body) => ({ body, authorization: basic(this.#clientId, this.#clientSecret) }),
      issuer,
      clientId,
      (body) => this.#refuseSecret(body),
    );
  }

  /** Refuses a body with a client secret in it, by the name Chabi reads one from or by being this client's. */
  #refuseSecret(body: unknown): void {
    if (namesClientSecret(body) || JSON.stringify(body).includes(JSON.stringify(this.#clientSecret))) {
      throw new TypeError("the body holds a client secret: this client sends its own in the Authorization header, and nowhere else");
    }
  }

  /**
   * Makes an account. `fields` has the values of the tenant's user fields: `signUpFields` says
   * which there are, and which a registration needs. A number that JSON does not carry exactly
   * is a TypeError before anything is sent; every other rule is Chabi's (`validation_failed`,
   * with `fields.<name>` in `details`).
   */
  async register(input: { email: string; password: string; name?: string; fields?: UserFieldsInput }, call?: Call): Promise<User> {
    return this.#api.register(input, extraOf(call));
  }

  /**
   * What an invitation is for, so that a page can greet the person. It does not use the token
   * up. Every token that is no good is `invalid_verification_token`, whatever is wrong with it.
   *
   * The token is a secret: whoever has it can create the account. Take it out of the address
   * bar, and load nothing from others on the page that gets it.
   */
  async inspectInvitation(token: string, call?: Call): Promise<InvitationInfo> {
    return this.#api.inspectInvitation(token, extraOf(call));
  }

  /**
   * Makes the account of an invitation, with the address, the roles, the groups and the field
   * values that are in it, also while the tenant has closed sign-up. It does not sign the user
   * in. A refused password, name or value (`validation_failed`) does not use the token up.
   */
  async acceptInvitation(input: InvitationAcceptance, call?: Call): Promise<User> {
    return this.#api.acceptInvitation(input, extraOf(call));
  }

  /**
   * Rejects with MfaRequiredError when the user has MFA: finish with `loginMfa`. Rejects
   * with MfaEnrollmentRequiredError when the tenant requires MFA and the user has none:
   * call `beginMfaEnrollment`, then `loginMfa`.
   */
  async login(input: { email: string; password: string; deviceToken?: string }, call?: Call): Promise<Tokens> {
    return this.#api.login(input, extraOf(call));
  }

  /**
   * The second step. After a wrong code (`invalid_mfa_code`) the same `mfaToken` can be
   * tried again with another code. A code that was accepted has used up both.
   */
  async loginMfa(input: SecondStep & DeviceOptions, call?: Call): Promise<Tokens> {
    return this.#api.loginMfa(input, extraOf(call));
  }

  /**
   * Sets up an authenticator app for a sign-in that was answered with
   * MfaEnrollmentRequiredError. It opens no session: send the app's first code with the
   * same `enrollmentToken` to `loginMfa` or `authorize`, whose result then has the
   * `recoveryCodes`. Calling it again replaces the key that is waiting.
   */
  async beginMfaEnrollment(input: { enrollmentToken: string }, call?: Call): Promise<MfaEnrollment> {
    return this.#api.beginMfaEnrollment(input, extraOf(call));
  }

  /** One use of a refresh token: the answer holds the next one, and a second use of this one ends the session. */
  async refresh(refreshToken: string, call?: Call): Promise<Tokens> {
    return this.#api.refresh(refreshToken, extraOf(call));
  }

  async logout(refreshToken: string, call?: Call): Promise<void> {
    return this.#api.logout(refreshToken, extraOf(call));
  }

  async profile(accessToken: string, call?: Call): Promise<Profile> {
    return this.#api.profile(accessToken, extraOf(call));
  }

  /**
   * Changes the user's own name, values of user fields, or both, and gives the profile after
   * it. What is left out keeps its value, and `null` clears a field. Users can set the fields
   * that are theirs to edit; any other is refused as one that does not exist.
   */
  async updateProfile(accessToken: string, input: ProfileUpdate, call?: Call): Promise<Profile> {
    return this.#api.updateProfile(accessToken, input, extraOf(call));
  }

  /** The user fields that a sign-up form asks for, oldest first. They are the same while the tenant has closed sign-up. */
  async signUpFields(call?: Call): Promise<SignUpField[]> {
    return this.#api.signUpFields(extraOf(call));
  }

  /**
   * Asks for an authorization code. The answer's `state` and `iss` are checked before it is
   * returned. Chabi takes the client ID from the body here and reads no secret, so none is
   * sent; `exchangeCode` sends it.
   */
  async authorize(
    input: Credentials & DeviceOptions & { redirectUri: string; pkce: Pkce; scope?: string; nonce?: string },
    call?: Call,
  ): Promise<Authorization> {
    return this.#api.authorize(input, extraOf(call));
  }

  async exchangeCode(input: { code: string; redirectUri: string; verifier: string }, call?: Call): Promise<Tokens> {
    return this.#api.exchangeCode(input, extraOf(call));
  }

  /**
   * What Chabi says about an access token now, after a sign-out or a change of roles too.
   * A token that is not good for anything is `{ active: false }` and not an error.
   *
   * Chabi answers for the tokens of every application of the same tenant. `active` alone
   * does not say that the token was made for this one: compare `clientId`.
   *
   * Every call comes from this server's address, and Chabi limits the calls from one
   * address (`rate_limited`), so it is not for every request of a busy API.
   */
  async introspect(token: string): Promise<Introspection> {
    return this.#api.introspect(token, extraOf(undefined));
  }

  /**
   * An access token of the application itself: no user and no refresh token.
   *
   * It carries roles and permissions only if a tenant administrator gave the application
   * roles. The verifiers and permission checks accept it when its audience is theirs, so a
   * handler that needs a user must check for one: such a token has no `sid` and its `sub`
   * equals the client ID.
   */
  async clientCredentials(): Promise<Tokens> {
    return this.#api.clientCredentials(extraOf(undefined));
  }

  /**
   * Any other route of Chabi, with the same errors. With `bearer` the call is the
   * user's. Without it, it carries the application's identification, unless `identify`
   * is false. A body with a client secret in it is refused. Returns the `data` of the
   * answer as it was received.
   *
   * - **Only `data`, not `meta`.** A list comes one page at a time, and `total` and
   *   `next_cursor` are in `meta`: a longer list is cut at the page size without a sign.
   *   Ask with `?limit=&offset=` (at most 100 at a time) until a page has fewer entries
   *   than its limit.
   * - **Only routes that answer in Chabi's envelope.** One that does not, such as
   *   `/api/v1/oauth/userinfo`, `/readyz` or a metadata document, fails with
   *   `invalid_response`: call it with `fetch`.
   */
  async request<T = unknown>(
    method: Method,
    path: string,
    options: { body?: unknown; bearer?: string; identify?: boolean } = {},
    call?: Call,
  ): Promise<T> {
    return this.#api.request<T>(method, path, options, extraOf(call));
  }

  // ---- groups, for an administrator of the tenant ----

  /**
   * Makes a group. The name is unique in the tenant (`name_taken`), and a tenant has at
   * most 500 groups (`group_limit_reached`).
   */
  async createGroup(bearer: string, tenantId: string, input: GroupInput, call?: Call): Promise<Group> {
    return toGroup(await manage(this.#api, CREATE_GROUP, bearer, { tenantId }, { body: newGroup(input) }, extraOf(call)));
  }

  /** One page of the tenant's groups, the newest first. */
  async listGroups(bearer: string, tenantId: string, page?: Page, call?: Call): Promise<Group[]> {
    return toList(await manage(this.#api, LIST_GROUPS, bearer, { tenantId }, { page }, extraOf(call)), toGroup);
  }

  /** A group, without its roles and members. */
  async getGroup(bearer: string, tenantId: string, groupId: string, call?: Call): Promise<Group> {
    return toGroup(await manage(this.#api, GET_GROUP, bearer, { tenantId, groupId }, {}, extraOf(call)));
  }

  /**
   * Changes what is given; an empty name is refused. The roles and members stay. It overwrites
   * what somebody else changed since the group was read.
   */
  async updateGroup(bearer: string, tenantId: string, groupId: string, input: GroupUpdate, call?: Call): Promise<Group> {
    return toGroup(await manage(this.#api, UPDATE_GROUP, bearer, { tenantId, groupId }, { body: changedGroup(input) }, extraOf(call)));
  }

  /** Deletes a group. Its members stay users, and lose the roles they had only through it. */
  async deleteGroup(bearer: string, tenantId: string, groupId: string, call?: Call): Promise<void> {
    await manage(this.#api, DELETE_GROUP, bearer, { tenantId, groupId }, {}, extraOf(call));
  }

  /** All roles of a group, sorted by name. There are at most 50. */
  async listGroupRoles(bearer: string, tenantId: string, groupId: string, call?: Call): Promise<Role[]> {
    return toList(await manage(this.#api, LIST_GROUP_ROLES, bearer, { tenantId, groupId }, {}, extraOf(call)), toRole);
  }

  /**
   * Gives a role to every member of a group, those who join later too. It can be repeated.
   * A role with the permission `chabi:admin` makes all of them administrators of the
   * tenant. A group has at most 50 roles (`group_role_limit_reached`).
   */
  async assignGroupRole(bearer: string, tenantId: string, groupId: string, roleId: string, call?: Call): Promise<void> {
    await manage(this.#api, ASSIGN_GROUP_ROLE, bearer, { tenantId, groupId, roleId }, {}, extraOf(call));
  }

  /**
   * Takes a role from a group. A member keeps it who also has it directly or through
   * another group, and access tokens that were issued keep it until they expire. A second
   * time it is `not_found`.
   */
  async unassignGroupRole(bearer: string, tenantId: string, groupId: string, roleId: string, call?: Call): Promise<void> {
    await manage(this.#api, UNASSIGN_GROUP_ROLE, bearer, { tenantId, groupId, roleId }, {}, extraOf(call));
  }

  /** One page of the users in a group, the newest user first. */
  async listGroupMembers(bearer: string, tenantId: string, groupId: string, page?: Page, call?: Call): Promise<User[]> {
    return toList(await manage(this.#api, LIST_GROUP_MEMBERS, bearer, { tenantId, groupId }, { page }, extraOf(call)), toUser);
  }

  /**
   * Puts a user into a group, and so gives them all of its roles. It can be repeated. If one
   * of the roles has the permission `chabi:admin`, the user becomes an administrator of the
   * tenant. A user is in at most 50 groups (`user_group_limit_reached`).
   */
  async addGroupMember(bearer: string, tenantId: string, groupId: string, userId: string, call?: Call): Promise<void> {
    await manage(this.#api, ADD_GROUP_MEMBER, bearer, { tenantId, groupId, userId }, {}, extraOf(call));
  }

  /**
   * Takes a user out of a group, and with it the roles they had only through it. Access
   * tokens that were issued keep them until they expire. A second time it is `not_found`.
   */
  async removeGroupMember(bearer: string, tenantId: string, groupId: string, userId: string, call?: Call): Promise<void> {
    await manage(this.#api, REMOVE_GROUP_MEMBER, bearer, { tenantId, groupId, userId }, {}, extraOf(call));
  }

  /** All groups a user is in, sorted by name. There are at most 50. */
  async listUserGroups(bearer: string, tenantId: string, userId: string, call?: Call): Promise<Group[]> {
    return toList(await manage(this.#api, LIST_USER_GROUPS, bearer, { tenantId, userId }, {}, extraOf(call)), toGroup);
  }

  // ---- invitations, for an administrator of the tenant ----

  /**
   * Invites a person by email. Chabi mails the token to the address; with `sendEmail: false` it
   * mails nothing, and the answer has the `token`, a secret for you to hand over.
   *
   * An open invitation of the same address is replaced, and its token stops working. So after a
   * lost answer, call it again: the token of the last call is the good one. An address with an
   * account in the tenant is `email_taken`. When the open one is being accepted it is
   * `invitation_in_progress`, and when others invite the same address at the same time `conflict`.
   *
   * With a role or a group that has the permission `chabi:admin`, the person becomes an
   * administrator of the tenant.
   */
  async createInvitation(bearer: string, tenantId: string, input: InvitationInput, call?: Call): Promise<SentInvitation> {
    return toSentInvitation(await manage(this.#api, CREATE_INVITATION, bearer, { tenantId }, { body: newInvitation(input) }, extraOf(call)));
  }

  /** One page of the tenant's invitations, the newest first; with `status`, only of those. None has its token. */
  async listInvitations(bearer: string, tenantId: string, page?: InvitationPage, call?: Call): Promise<Invitation[]> {
    return toList(await manage(this.#api, LIST_INVITATIONS, bearer, { tenantId }, { page, filters: ["status"] }, extraOf(call)), toInvitation);
  }

  /** An invitation, without its token. */
  async getInvitation(bearer: string, tenantId: string, invitationId: string, call?: Call): Promise<Invitation> {
    return toInvitation(await manage(this.#api, GET_INVITATION, bearer, { tenantId, invitationId }, {}, extraOf(call)));
  }

  /**
   * Makes the token of an open or expired invitation stop working. One that was accepted or
   * revoked before is `invitation_closed`, and one that is being accepted `invitation_in_progress`.
   * Seldom, `conflict` says that it changed at the same moment: try again.
   */
  async revokeInvitation(bearer: string, tenantId: string, invitationId: string, call?: Call): Promise<void> {
    await manage(this.#api, REVOKE_INVITATION, bearer, { tenantId, invitationId }, {}, extraOf(call));
  }

  /**
   * Gives an open or expired invitation a new token and a new lifetime, and makes the caller its
   * sender. The old token stops working. The token is mailed or answered as by
   * `createInvitation`. The field values of an expired invitation are gone, and stay so.
   *
   * One that was accepted or revoked is `invitation_closed`, one whose address has an account by
   * now `email_taken`, one that is being accepted `invitation_in_progress`, and one that somebody
   * else resends at the same time `conflict`: then their token is the one that works.
   */
  async resendInvitation(bearer: string, tenantId: string, invitationId: string, input?: InvitationSending, call?: Call): Promise<SentInvitation> {
    return toSentInvitation(await manage(this.#api, RESEND_INVITATION, bearer, { tenantId, invitationId }, { body: sending(input) }, extraOf(call)));
  }

  /** What a logged client shows. */
  toJSON(): { baseUrl: string; clientId: string } {
    return { baseUrl: this.#baseUrl, clientId: this.#clientId };
  }

  /** The same for the console of Node.js, Deno and Bun, which asks this and not `toJSON`. */
  [Symbol.for("nodejs.util.inspect.custom")](): { baseUrl: string; clientId: string } {
    return this.toJSON();
  }
}
