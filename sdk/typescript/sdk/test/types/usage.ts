/**
 * What an application writes, compiled and never run (`npm run typecheck`). It imports the
 * package by its name, so it sees the declarations that are in dist.
 */
import {
  ChabiApiError,
  ChabiError,
  ChabiUnavailableError,
  Codes,
  ForbiddenError,
  KeysUnavailableError,
  MfaEnrollmentRequiredError,
  MfaRequiredError,
  SignedOutError,
  TokenError,
  VERSION,
} from "@chabi/sdk";
import type {
  Group, GroupUpdate, Invitation, InvitationInfo, InvitationInput, MfaEnrollment, Profile, ProfileUpdate, Role, SentInvitation, SignUpField, Tokens, User, UserFields,
  UserFieldsInput,
} from "@chabi/sdk";
import { PublicClient, Session, createPkce, memoryStore } from "@chabi/sdk/client";
import type { SecondStep } from "@chabi/sdk/client";
import { ConfidentialClient, RefreshGate } from "@chabi/sdk/server";
import { Claims, createVerifier } from "@chabi/sdk/verify";

const baseUrl = "https://id.example.com";
const clientId = "app";

export const client = new PublicClient({ baseUrl, clientId });
export const session: Session = client.session({ store: memoryStore() });
export const another = new Session({ api: client });
export const confidential = new ConfidentialClient({ baseUrl, clientId, clientSecret: "x" });
export const gate = new RefreshGate({ refresh: (token, call) => confidential.refresh(token, call) });
export const refreshed = gate.refresh("token", "session", { forwarded: { ip: "203.0.113.7", userAgent: "Browser" } });
export const verifier = createVerifier({ issuer: baseUrl, audience: clientId, algorithms: ["RS256"] });
export const claims = new Claims({ iss: baseUrl, sub: "user", aud: clientId, exp: 0 });
export const pkce = createPkce();
export const version: string = VERSION;

// @ts-expect-error: the public client takes no secret
new PublicClient({ baseUrl, clientId, clientSecret: "x" });
// @ts-expect-error: a verifier has to be told the audience
createVerifier({ issuer: baseUrl });
// @ts-expect-error: only the RSA algorithms
createVerifier({ issuer: baseUrl, audience: clientId, algorithms: ["HS256"] });

export const errors: ChabiError[] = [
  new ChabiError("a_code", "message"),
  new ChabiApiError({ status: 400, code: Codes.invalidInput, message: "message" }),
  new MfaRequiredError({ status: 401, code: Codes.mfaRequired, message: "message" }),
  new ChabiUnavailableError("unavailable", "message"),
  new SignedOutError(),
  new MfaEnrollmentRequiredError({ status: 401, code: Codes.mfaEnrollmentRequired, message: "message" }),
  new TokenError("invalid_token", "reason"),
  new ForbiddenError(),
  new KeysUnavailableError(),
];

export function codeOf(err: ChabiError): string {
  const code: string = err.code;
  // The names are literal types, not string.
  const mfa: "mfa_required" = Codes.mfaRequired;
  return err.code === mfa ? mfa : code;
}

export function use(tokens: Tokens): Promise<void> {
  return session.adopt(tokens);
}

export async function setUp(err: MfaEnrollmentRequiredError, mfaCode: string): Promise<string[] | undefined> {
  const { enrollmentToken } = err;
  const enrollment: MfaEnrollment = await client.beginMfaEnrollment({ enrollmentToken });
  await confidential.beginMfaEnrollment({ enrollmentToken }, { forwarded: { ip: "203.0.113.7" } });
  const step: SecondStep = { enrollmentToken, mfaCode };
  await confidential.loginMfa(step);
  await client.authorize({ ...step, redirectUri: enrollment.otpauthUri, pkce: await createPkce() });
  await client.signInWithPkce({ ...step, redirectUri: "app:/callback" });
  const authorization = await confidential.authorize({ ...step, redirectUri: "app:/callback", pkce: await createPkce() });
  const tokens: Tokens = await client.loginMfa(step);
  return tokens.recoveryCodes ?? authorization.recoveryCodes;
}

// @ts-expect-error: the set-up takes the enrollment token
client.beginMfaEnrollment({ mfaToken: "x" });
// @ts-expect-error: the second step takes a code
client.loginMfa({ enrollmentToken: "x" });

export async function groups(admin: string, tenantId: string, userId: string): Promise<[Role[], User[], Group[]]> {
  const group: Group = await confidential.createGroup(admin, tenantId, { name: "support" }, { forwarded: { ip: "203.0.113.7" } });
  const update: GroupUpdate = { description: "" };
  await confidential.updateGroup(admin, tenantId, group.id, update);
  await confidential.addGroupMember(admin, tenantId, group.id, userId);
  return [
    await confidential.listGroupRoles(admin, tenantId, group.id),
    await confidential.listGroupMembers(admin, tenantId, group.id, { limit: 100, offset: 0 }),
    await confidential.listGroups(admin, tenantId),
  ];
}

// @ts-expect-error: the public client has no method for groups
client.createGroup("x", "x", { name: "x" });
// @ts-expect-error: a group needs a name
confidential.createGroup("x", "x", { description: "x" });

export async function userFields(accessToken: string): Promise<UserFields> {
  const form: SignUpField[] = await client.signUpFields();
  await confidential.signUpFields({ forwarded: { ip: "203.0.113.7" } });
  const values: UserFieldsInput = {};
  for (const { name, type, options } of form) values[name] = type === "boolean" ? true : options[0];
  const user: User = await client.register({ email: "x", password: "x", fields: values });
  await confidential.register({ email: "x", password: "x", fields: { ...user.fields, badge: 7, team: null } });
  const update: ProfileUpdate = { name: "x", fields: { team: null, badge: 7, remote: false } };
  update.fields = values;
  const profile: Profile = await client.updateProfile(accessToken, update);
  await confidential.updateProfile(accessToken, { fields: { team: null } }, { forwarded: { ip: "203.0.113.7" } });
  const team: string | number | boolean | undefined = claims.fields["team"];
  return team === undefined ? profile.fields : { team };
}

// @ts-expect-error: a value is a string, a number or a boolean
client.register({ email: "x", password: "x", fields: { team: ["x"] } });
// @ts-expect-error: the fields of a token are read only
claims.fields["team"] = "x";

export async function invitations(admin: string, tenantId: string): Promise<User> {
  const given: InvitationInput = { email: "x", roleIds: ["x"], groupIds: [], fields: { team: null }, expiresInSeconds: 3600, sendEmail: false };
  const sent: SentInvitation = await confidential.createInvitation(admin, tenantId, given, { forwarded: { ip: "203.0.113.7" } });
  const again = await confidential.resendInvitation(admin, tenantId, sent.invitation.id);
  await confidential.resendInvitation(admin, tenantId, sent.invitation.id, { sendEmail: true });
  const open: Invitation[] = await confidential.listInvitations(admin, tenantId, { status: "pending", limit: 100 });
  await confidential.revokeInvitation(admin, tenantId, open[0]?.id ?? (await confidential.getInvitation(admin, tenantId, "x")).id);
  // The token is optional: Chabi mailed it otherwise.
  const token: string | undefined = again.token;
  if (token === undefined) throw new Error("mailed");
  const info: InvitationInfo = await client.inspectInvitation(token);
  await confidential.inspectInvitation(token, { forwarded: { ip: "203.0.113.7" } });
  await confidential.acceptInvitation({ token, password: "x" }, { forwarded: { ip: "203.0.113.7" } });
  return client.acceptInvitation({ token, password: "x", name: info.name, fields: { team: null } });
}

// @ts-expect-error: the public client has no administrator's method for invitations
client.createInvitation("x", "x", { email: "x" });
// @ts-expect-error: an invitation needs an address
confidential.createInvitation("x", "x", { name: "x" });
// @ts-expect-error: an invitation is accepted with a password
client.acceptInvitation({ token: "x" });
