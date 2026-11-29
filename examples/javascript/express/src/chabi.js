// Calls Chabi's REST API on behalf of this application. The client holds the
// client secret, which is why it lives on the server and never in a browser.

/**
 * Chabi's response shape: `data` on success, `error` on failure.
 * @typedef {{ data?: unknown, error?: unknown }} Envelope
 */

/**
 * The live state of a token as reported by Chabi.
 * @typedef {{ active: boolean, sub?: string, email?: string, roles?: string[], permissions?: string[] }} Introspection
 */

/** Chabi could not be reached or answered with something that is not its API. */
export class ChabiUnavailableError extends Error {
  /**
   * @param {string} message
   * @param {ErrorOptions} [options]
   */
  constructor(message, options) {
    super(message, options);
    this.name = "ChabiUnavailableError";
  }
}

export class ChabiClient {
  #baseUrl;
  #authorization;

  /** @param {{ chabiUrl: string, clientId: string, clientSecret: string }} config */
  constructor(config) {
    this.#baseUrl = config.chabiUrl;
    // HTTP Basic: client_id as the username, client_secret as the password.
    this.#authorization = "Basic " + Buffer.from(`${config.clientId}:${config.clientSecret}`).toString("base64");
  }

  /**
   * Sends a JSON body with the application's credentials and returns Chabi's
   * status and envelope.
   * @param {string} path
   * @param {unknown} body
   * @returns {Promise<{ status: number, body: Envelope }>}
   */
  async post(path, body) {
    let res;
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
      const parsed = JSON.parse(text);
      if (typeof parsed === "object" && parsed !== null) {
        return { status: res.status, body: parsed };
      }
    } catch {
      // fall through
    }
    throw new ChabiUnavailableError(`unexpected response from chabi: POST ${path} -> ${res.status}`);
  }

  /**
   * Asks Chabi whether a token is valid right now (session not revoked, user active).
   * @param {string} token
   * @returns {Promise<Introspection>}
   */
  async introspect(token) {
    const { status, body } = await this.post("/api/v1/auth/introspect", { token });
    const data = /** @type {Introspection | undefined} */ (body.data);
    if (status !== 200 || typeof data !== "object" || data === null || typeof data.active !== "boolean") {
      throw new ChabiUnavailableError(`introspection failed with status ${status}`);
    }
    return data;
  }
}
