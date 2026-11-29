// Settings come from the environment (see examples/.env, written by examples/setup.sh).

export interface Config {
  chabiUrl: string;
  issuer: string;
  clientId: string;
  clientSecret: string;
  port: number;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const chabiUrl = (env.CHABI_URL || "http://localhost:8080").replace(/\/+$/, "");
  const clientId = env.CHABI_CLIENT_ID ?? "";
  const clientSecret = env.CHABI_CLIENT_SECRET ?? "";
  if (!clientId || !clientSecret) {
    throw new Error("CHABI_CLIENT_ID and CHABI_CLIENT_SECRET are required (run examples/setup.sh and load examples/.env)");
  }
  const port = Number(env.PORT || 9003);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`PORT must be a port number, got "${env.PORT}"`);
  }
  return {
    chabiUrl,
    // The issuer differs from the URL only when Chabi is reached on an
    // internal address, for example from inside a container.
    issuer: env.CHABI_ISSUER || chabiUrl,
    clientId,
    clientSecret,
    port,
  };
}
