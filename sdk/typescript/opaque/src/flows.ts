import { client, ready } from "@serenity-kit/opaque";
import { ChabiOpaqueError } from "./errors.js";
import { writeFields } from "./fields.js";
import type { UserFieldsInput } from "./fields.js";
import { KEY_STRETCHING, normalizePassword } from "./suite.js";
import type { Operation, Transport, TransportBody } from "./transport.js";

export interface LoginProof {
  loginId: string;
  ke3: string;
  expiresIn: number;
}

const BASE64URL = /^[A-Za-z0-9_-]+$/;

function invalidResponse(what: string): ChabiOpaqueError {
  return new ChabiOpaqueError(502, "invalid_response", `The Chabi server sent a malformed ${what}.`);
}

function field(answer: Record<string, unknown>, name: string, what: string, binary: boolean): string {
  const v = answer[name];
  // The base64url shape check is a redundant defence: the library/Chabi refuses
  // the same input; kept so the route/SDK rejects first.
  if (typeof v !== "string" || v === "" || (binary && !BASE64URL.test(v))) {
    throw invalidResponse(what);
  }
  return v;
}

/** Runs the client half of a sign-in up to the proof; the password stays here. */
export async function proveLogin(t: Transport, input: { email: string; password: string }): Promise<LoginProof> {
  await ready;
  const password = normalizePassword(input.password);
  const { clientLoginState, startLoginRequest } = client.startLogin({ password });
  const started = await t("login/start", { email: input.email, ke1: startLoginRequest });
  const loginId = field(started, "login_id", "sign-in answer", false);
  const ke2 = field(started, "ke2", "sign-in answer", true);
  let finished: ReturnType<typeof client.finishLogin>;
  try {
    finished = client.finishLogin({ clientLoginState, loginResponse: ke2, password, keyStretching: KEY_STRETCHING });
  } catch {
    throw invalidResponse("sign-in answer");
  }
  if (finished === undefined) {
    throw new ChabiOpaqueError(401, "invalid_credentials", "The email or password is wrong.");
  }
  const expires = started.expires_in;
  return {
    loginId,
    ke3: finished.finishLoginRequest,
    expiresIn: typeof expires === "number" ? expires : 0,
  };
}

export async function signIn(
  t: Transport,
  input: { email: string; password: string; deviceToken?: string },
): Promise<Record<string, unknown>> {
  const proof = await proveLogin(t, input);
  const body: Record<string, string> = { login_id: proof.loginId, ke3: proof.ke3 };
  if (input.deviceToken !== undefined) {
    body.device_token = input.deviceToken;
  }
  return t("login/finish", body);
}

async function register(
  t: Transport,
  ops: { start: Operation; finish: Operation },
  password: string,
  startExtra: TransportBody,
  finishExtra: Record<string, string>,
  accessToken?: string,
): Promise<Record<string, unknown>> {
  await ready;
  const pw = normalizePassword(password);
  const { clientRegistrationState, registrationRequest } = client.startRegistration({ password: pw });
  const started = await t(ops.start, { ...startExtra, registration_request: registrationRequest }, accessToken);
  const registrationId = field(started, "registration_id", "registration answer", false);
  const response = field(started, "registration_response", "registration answer", true);
  let record: string;
  try {
    record = client.finishRegistration({
      clientRegistrationState,
      registrationResponse: response,
      password: pw,
      keyStretching: KEY_STRETCHING,
    }).registrationRecord;
  } catch {
    throw invalidResponse("registration answer");
  }
  return t(ops.finish, { ...finishExtra, registration_id: registrationId, record }, accessToken);
}

/** The body of a start with the name and the fields, when they were given. */
function withProfile(body: Record<string, string>, input: { name?: string; fields?: UserFieldsInput }): TransportBody {
  const start: Record<string, TransportBody[string]> = { ...body };
  if (input.name !== undefined) {
    start.name = input.name;
  }
  const fields = input.fields === undefined ? undefined : writeFields(input.fields);
  if (fields !== undefined) {
    start.fields = fields;
  }
  return start;
}

export async function signUp(
  t: Transport,
  input: { email: string; password: string; name?: string; fields?: UserFieldsInput },
): Promise<Record<string, unknown>> {
  const start = withProfile({ email: input.email }, input);
  return register(t, { start: "register/start", finish: "register/finish" }, input.password, start, {});
}

/**
 * Makes the account of an invitation, with the address that is in it. `token` is a secret: whoever
 * has it can create the account. What is left out of `name` and `fields` keeps the value in the
 * invitation, and a field with `null` is cleared.
 */
export async function acceptInvitation(
  t: Transport,
  input: { token: string; password: string; name?: string; fields?: UserFieldsInput },
): Promise<Record<string, unknown>> {
  const start = withProfile({ token: input.token }, input);
  return register(t, { start: "invitation/start", finish: "invitation/finish" }, input.password, start, { token: input.token });
}

export async function resetPassword(t: Transport, input: { token: string; password: string }): Promise<void> {
  await register(t, { start: "reset/start", finish: "reset/finish" }, input.password, { token: input.token }, { token: input.token });
}

export async function changePassword(t: Transport, input: { accessToken: string; password: string }): Promise<void> {
  await register(t, { start: "me/start", finish: "me/finish" }, input.password, {}, {}, input.accessToken);
}
