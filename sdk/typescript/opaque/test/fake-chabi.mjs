import { server, ready } from "@serenity-kit/opaque";
import { ChabiOpaqueError } from "../dist/index.js";

/** An in-memory Chabi built on serenity's own server API. */
export async function fakeChabi() {
  await ready;
  const serverSetup = server.createSetup();
  const records = new Map(); // email -> record
  const registrations = new Map(); // id -> email
  const logins = new Map(); // id -> { state }
  const requests = [];
  let n = 0;

  const transport = async (op, body, accessToken) => {
    requests.push({ op, body: { ...body }, accessToken });
    switch (op) {
      case "register/start":
      case "reset/start":
      case "invitation/start":
      case "me/start": {
        const email = op === "register/start" ? body.email : `${op.split("/")[0]}@example.com`;
        const { registrationResponse } = server.createRegistrationResponse({
          serverSetup,
          userIdentifier: email,
          registrationRequest: body.registration_request,
        });
        const id = `reg${++n}`;
        registrations.set(id, email);
        return { registration_id: id, registration_response: registrationResponse };
      }
      case "register/finish":
      case "reset/finish":
      case "invitation/finish":
      case "me/finish": {
        const email = registrations.get(body.registration_id);
        if (email === undefined) throw new ChabiOpaqueError(400, "invalid_input", "bad registration");
        registrations.delete(body.registration_id);
        records.set(email, body.record);
        return op === "register/finish" || op === "invitation/finish" ? { email } : {};
      }
      case "login/start": {
        const { serverLoginState, loginResponse } = server.startLogin({
          serverSetup,
          registrationRecord: records.get(body.email) ?? null,
          startLoginRequest: body.ke1,
          userIdentifier: body.email,
        });
        const id = `login${++n}`;
        logins.set(id, serverLoginState);
        return { login_id: id, ke2: loginResponse, expires_in: 60 };
      }
      case "login/finish": {
        const state = logins.get(body.login_id);
        logins.delete(body.login_id);
        if (state === undefined) throw new ChabiOpaqueError(401, "invalid_credentials", "bad login");
        try {
          server.finishLogin({ serverLoginState: state, finishLoginRequest: body.ke3 });
        } catch {
          throw new ChabiOpaqueError(401, "invalid_credentials", "bad login");
        }
        return { access_token: "at", refresh_token: "rt", token_type: "Bearer" };
      }
    }
    throw new Error(`unknown op ${op}`);
  };
  return { transport, requests, records };
}
