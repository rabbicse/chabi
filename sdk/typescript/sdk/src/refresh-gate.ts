/**
 * One refresh per refresh token, for a server that holds the sessions of many users (a
 * backend for a web frontend, with the tokens in a sealed cookie or a session store).
 *
 * Chabi's refresh tokens work once, and a second use of one ends the whole session (it
 * looks like theft). A browser sends several requests at once, all with the same expiring
 * session, so without this they would race to refresh and sign the user out.
 *
 * New, not independently reviewed, not published yet.
 */
import { createHash } from "node:crypto";
import { endsSession, usedTokenUp } from "./errors.js";
import { assertFunction } from "./http.js";
import type { Forwarded } from "./server.js";
import type { Tokens } from "./types.js";

/** What one refresh is told besides the token. The gate hands it on as it is. */
export interface RefreshCall {
  /** The user the refresh is made for, as `ConfidentialClient` takes it. */
  forwarded?: Forwarded;
}

export interface RefreshGateOptions {
  /**
   * The call to Chabi, e.g. `(token, call) => client.refresh(token, call)`. `call` is what
   * `RefreshGate.refresh` was given. Give it a time limit, as the SDK's clients have:
   * every request with the same token waits for a running one.
   */
  refresh(refreshToken: string, call?: RefreshCall): Promise<Tokens>;
  /**
   * For how long the outcome of a refresh is given to requests that still come with the
   * old token. Default 30. It counts from the arrival of the answer. With 0 only a running
   * refresh is shared.
   */
  rememberSeconds?: number;
  /**
   * A clock in milliseconds, of which only differences count. Default: `performance.now`,
   * which a change of the computer's clock does not move.
   */
  now?: () => number;
}

interface Entry {
  /** When it is to be dropped, on the gate's clock. Set when the refresh has settled: until then it is kept. */
  until: number;
  /** The session as the caller named it. */
  readonly sessionId: string | undefined;
  /** The session as the answer named it. */
  answeredId: string | undefined;
  running: boolean;
  /** The sessions that were forgotten while it ran: the answer can still name one of them. */
  readonly forgotten: Set<string>;
  readonly result: Promise<Tokens | null>;
}

function isText(value: unknown): boolean {
  return typeof value === "string" && value !== "";
}

/**
 * Shares one refresh among all the requests that come with the same refresh token: those
 * that come while it runs, and for `rememberSeconds` those that come after it.
 *
 * It works within one process. Several processes or machines do not know of each other's
 * refreshes: send all requests of a session to the same one, or the second use of a token
 * ends the session.
 *
 * What it holds in memory: the new tokens, for `rememberSeconds` and from then on until
 * the next call of any kind. Whoever has the old refresh token gets them in that time.
 * The old token itself is not kept, only its SHA-256.
 */
export class RefreshGate {
  readonly #options: RefreshGateOptions;
  readonly #rememberMs: number;
  readonly #now: () => number;
  /** By the SHA-256 of the refresh token. */
  readonly #entries = new Map<string, Entry>();

  constructor(options: RefreshGateOptions) {
    if (typeof options?.refresh !== "function") throw new TypeError("refresh must be a function");
    const remember = options.rememberSeconds ?? 30;
    if (!Number.isFinite(remember) || remember < 0) throw new TypeError("rememberSeconds must be a number of seconds, 0 or more");
    assertFunction(options.now, "now");
    this.#options = options;
    this.#rememberMs = remember * 1000;
    this.#now = options.now ?? (() => performance.now());
  }

  /**
   * The new tokens for this refresh token, or null when Chabi refused the token (code
   * `invalid_refresh_token`, `refresh_token_reused` or `invalid_grant`) or has disabled
   * the account (`account_disabled`), and when its answer has no usable tokens, as for a
   * `Session`: the user has to sign in again. A `refresh` of your own has to give an
   * `accessToken` and a `refreshToken`.
   * Any other failure is thrown, to all who waited for it, and not remembered: keep the
   * session as it is, and the next call asks Chabi again. A wrong client secret
   * (`invalid_client`) is one of these. The limit of that: after a time-out, a lost answer
   * or a 5xx, Chabi may have used the token up already. Then the next call is a second
   * use, which ends the session, and the user has to sign in again.
   *
   * Pass the `sessionId` that belongs to the token when it is known, for `forget`. All
   * callers of one refresh get the same object, so do not change it.
   *
   * Pass `call` with the user's `forwarded`. Without it Chabi sees every refresh come from
   * this server: all users share its rate limit for one address, and a device it keeps
   * track of is recorded with this server's address and agent. Callers that share one
   * refresh share the `call` of the first of them; that of the others is not used.
   */
  async refresh(refreshToken: string, sessionId?: string, call?: RefreshCall): Promise<Tokens | null> {
    if (typeof refreshToken !== "string" || refreshToken === "") throw new TypeError("refreshToken must be a string that is not empty");
    // From here to the end nothing is waited for, so two calls cannot both find no entry.
    const now = this.#dropOld();
    const key = createHash("sha256").update(refreshToken).digest("base64url");
    const known = this.#entries.get(key);
    // The drop does not reach an entry behind a newer one, when a clock of your own was set back.
    if (known !== undefined && (known.running || known.until > now)) return known.result;
    this.#entries.delete(key);

    const started = { until: 0, sessionId, answeredId: undefined, running: true, forgotten: new Set<string>() };
    // The entry gets the promise and not the token: nothing that outlives the call may hold that.
    const entry: Entry = Object.assign(started, { result: this.#outcome(key, started, this.#ask(refreshToken, call)) });
    this.#entries.set(key, entry);
    return entry.result;
  }

  /**
   * Drops what is remembered of a session. Call it at sign-out and when a session was
   * revoked: otherwise a request with a copy of the old refresh token could still collect
   * the new tokens. A refresh that is running is dropped too, and is not remembered when
   * it settles, but requests that already wait for it get its tokens. So a sign-out must
   * also revoke the session at Chabi (`logout`): this alone signs nobody out. Call `logout`
   * first, and this when it has settled, also when it failed. The other way round, a
   * request between the two can start a new refresh, whose tokens are then remembered.
   */
  forget(sessionId: string): void {
    this.#dropOld();
    if (!sessionId) return; // entries without a session are not the entries of "no session"
    for (const [key, entry] of this.#entries) {
      if (entry.sessionId === sessionId || entry.answeredId === sessionId) this.#entries.delete(key);
      else if (entry.running) entry.forgotten.add(sessionId);
    }
  }

  /**
   * Drops the entries past their time and returns the time. A refresh that is running
   * stays: a second one would end the session. The settled entries are in the order they
   * settled and live equally long from then, so behind the first of them that has time
   * left there is nothing to drop.
   */
  #dropOld(): number {
    const now = this.#now();
    for (const [key, entry] of this.#entries) {
      if (entry.running) continue;
      if (entry.until > now) break;
      this.#entries.delete(key);
    }
    return now;
  }

  /** `async`, so that a function that throws is one that rejects. */
  async #ask(refreshToken: string, call: RefreshCall | undefined): Promise<Tokens> {
    return this.#options.refresh(refreshToken, call);
  }

  /** What the callers get, once `asked` has settled. */
  async #outcome(key: string, entry: Omit<Entry, "result">, asked: Promise<Tokens>): Promise<Tokens | null> {
    try {
      const tokens = await asked;
      // An answer without what the session goes on with: the token is used and there is no next one.
      if (!isText(tokens?.accessToken) || !isText(tokens.refreshToken)) return null;
      entry.answeredId = tokens.sessionId;
      if (entry.answeredId !== undefined && entry.forgotten.has(entry.answeredId)) this.#drop(key, entry);
      return tokens;
    } catch (error) {
      if (endsSession(error) || usedTokenUp(error)) return null;
      this.#drop(key, entry);
      throw error;
    } finally {
      this.#settled(key, entry);
    }
  }

  /** Starts the time of an entry and puts it behind those that settled before it. */
  #settled(key: string, entry: Omit<Entry, "result">): void {
    entry.running = false;
    entry.until = this.#now() + this.#rememberMs;
    const kept = this.#entries.get(key);
    if (kept !== entry) return;
    this.#entries.delete(key);
    this.#entries.set(key, kept);
  }

  /** Drops this very entry: after a `forget` the key can be that of a newer one. */
  #drop(key: string, entry: Omit<Entry, "result">): void {
    if (this.#entries.get(key) === entry) this.#entries.delete(key);
  }
}
