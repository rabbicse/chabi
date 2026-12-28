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
  MfaRequiredError,
  SignedOutError,
  TokenError,
  VERSION,
} from "@chabi/sdk";
import type { Tokens } from "@chabi/sdk";
import { PublicClient, Session, createPkce, memoryStore } from "@chabi/sdk/client";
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
