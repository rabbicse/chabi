// Interop driver: reads one JSON request from stdin, runs one flow of the built
// client (../dist/index.js) and writes one JSON line. It never writes the password
// or an error message. Used only by src/tests/e2e/opaque_interop_test.go.
import {
  ChabiOpaqueError,
  acceptInvitation,
  changePassword,
  fetchTransport,
  proveLogin,
  resetPassword,
  signIn,
  signUp,
} from "../dist/index.js";

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

function write(result) {
  process.stdout.write(JSON.stringify(result) + "\n");
}

try {
  const req = JSON.parse(await readStdin());
  const t = fetchTransport({ baseUrl: req.baseUrl, clientId: req.clientId });
  let data = null;
  switch (req.op) {
    case "signUp":
      data = await signUp(t, { email: req.email, password: req.password, name: req.name });
      break;
    case "signIn":
      data = await signIn(t, { email: req.email, password: req.password });
      break;
    case "proveLogin": {
      const proof = await proveLogin(t, { email: req.email, password: req.password });
      data = { loginId: proof.loginId, ke3: proof.ke3 };
      break;
    }
    case "acceptInvitation":
      data = await acceptInvitation(t, { token: req.token, password: req.password, name: req.name, fields: req.fields });
      break;
    case "resetPassword":
      await resetPassword(t, { token: req.token, password: req.password });
      break;
    case "changePassword":
      await changePassword(t, { accessToken: req.accessToken, password: req.password });
      break;
    default:
      throw new TypeError("unknown op");
  }
  write({ ok: true, data });
} catch (err) {
  if (err instanceof ChabiOpaqueError) {
    write({ ok: false, status: err.status, code: err.code, details: err.details });
  } else {
    write({ ok: false, status: 0, code: "driver_error", details: { name: err instanceof Error ? err.name : "unknown" } });
  }
}
