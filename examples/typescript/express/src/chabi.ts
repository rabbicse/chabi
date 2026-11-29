// Calls Chabi's REST API on behalf of this application. The client holds the
// client secret, which is why it lives on the server and never in a browser.

import type { Config } from "./config.js";

/** Chabi's response shape: `data` on success, `error` on failure. */
export interface Envelope {
  data?: unknown;
  error?: unknown;
}

export interface ChabiResponse {
  status: number;
  body: Envelope;
}

/** The live state of a token as reported by Chabi. */
export interface Introspection {
  active: boolean;
  sub?: string;
  email?: string;
  roles?: string[];
  permissions?: string[];
}

/** Chabi could not be reached or answered with something that is not its API. */
export class ChabiUnavailableError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "ChabiUnavailableError";
  }
}

export class ChabiClient {
  readonly #baseUrl: string;
  readonly #authorization: string;

  constructor(config: Pick<Config, "chabiUrl" | "clientId" | "clientSecret">) {
    this.#baseUrl = config.chabiUrl;
    // HTTP Basic: client_id as the username, client_secret as the password.
    this.#authorization = "Basic " + Buffer.from(`${config.clientId}:${config.clientSecret}`).toString("base64");
  }

  /** Sends a JSON body with the application's credentials and returns Chabi's status and envelope. */
  async post(path: string, body: unknown): Promise<ChabiResponse> {
    let res: Response;
    try {
      res = await fetch(this.#baseUrl + path, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          Authorization: this.#authorization,
        },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(10_000),
      });
    } catch (cause) {
      throw new ChabiUnavailableError(`chabi unreachable: POST ${path}`, { cause });
    }

    const text = await res.text();
    if (text === "") {
      return { status: res.status, body: {} }; // 204 and 202 have no body
    }
    try {
      const parsed: unknown = JSON.parse(text);
      if (typeof parsed === "object" && parsed !== null) {
        return { status: res.status, body: parsed as Envelope };
      }
    } catch {
      // fall through
    }
    throw new ChabiUnavailableError(`unexpected response from chabi: POST ${path} -> ${res.status}`);
  }

  /** Asks Chabi whether a token is valid right now (session not revoked, user active). */
  async introspect(token: string): Promise<Introspection> {
    const { status, body } = await this.post("/api/v1/auth/introspect", { token });
    const data = body.data;
    if (status !== 200 || typeof data !== "object" || data === null || typeof (data as Introspection).active !== "boolean") {
      throw new ChabiUnavailableError(`introspection failed with status ${status}`);
    }
    return data as Introspection;
  }
}
