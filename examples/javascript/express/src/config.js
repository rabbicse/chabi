// Settings come from the environment (see examples/.env, written by examples/setup.sh).

/**
 * @typedef {object} Config
 * @property {string} chabiUrl    Where this application reaches Chabi.
 * @property {string} issuer       The `iss` claim required in access tokens.
 * @property {string} accessTokenAlg The only signing algorithm accepted in access tokens.
 * @property {string} clientId     The application's client ID, and the required `aud`.
 * @property {string} clientSecret The application's secret. Server-side only.
 * @property {number} port         Port to listen on.
 */

/**
 * @param {NodeJS.ProcessEnv} [env]
 * @returns {Config}
 */
export function loadConfig(env = process.env) {
  const chabiUrl = (env.CHABI_URL || "http://localhost:8080").replace(/\/+$/, "");
  const clientId = env.CHABI_CLIENT_ID ?? "";
  const clientSecret = env.CHABI_CLIENT_SECRET ?? "";
  if (!clientId || !clientSecret) {
    throw new Error("CHABI_CLIENT_ID and CHABI_CLIENT_SECRET are required (run examples/setup.sh and load examples/.env)");
  }
  // Must equal Chabi's CHABI_ACCESS_TOKEN_ALG. Only these three are allowed, so
  // a typo can never enable "none" or an HMAC algorithm.
  const accessTokenAlg = env.CHABI_ACCESS_TOKEN_ALG || "RS512";
  if (!["RS256", "RS384", "RS512"].includes(accessTokenAlg)) {
    throw new Error(`CHABI_ACCESS_TOKEN_ALG must be RS256, RS384 or RS512, got "${accessTokenAlg}"`);
  }
  const port = Number(env.PORT || 9010);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`PORT must be a port number, got "${env.PORT}"`);
  }
  return {
    chabiUrl,
    // The issuer differs from the URL only when Chabi is reached on an
    // internal address, for example from inside a container.
    issuer: env.CHABI_ISSUER || chabiUrl,
    accessTokenAlg,
    clientId,
    clientSecret,
    port,
  };
}
