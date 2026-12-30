/**
 * Keeps one user signed in. Chabi's refresh tokens work once, and a second use of one
 * ends the whole session (it looks like theft), so everything here that reads or changes
 * the tokens runs one at a time, in the order it was asked for.
 *
 * New, not independently reviewed, not published yet.
 */
import { ChabiUnavailableError, SignedOutError, endsSession, usedTokenUp } from "./errors.js";
import type { ChabiApiError } from "./errors.js";
import { assertFunction, assertHeader, assertSecureUrl, discard, isRedirect } from "./http.js";
import { memoryStore } from "./store.js";
import type { TokenStore } from "./store.js";
import type { Tokens } from "./types.js";

/** The two calls a session makes. A PublicClient is one. Give them a time limit: every other call waits for a running one. */
export interface SessionApi {
  refresh(refreshToken: string): Promise<Tokens>;
  logout(refreshToken: string): Promise<void>;
}

export interface SessionOptions {
  api: SessionApi;
  /** Where the refresh token is kept. Default: `memoryStore()`. The access token never goes to it. */
  store?: TokenStore;
  /** An access token with this many seconds left or fewer is refreshed. Default 30. Keep it well below the token's lifetime: otherwise every call refreshes. */
  refreshSkewSeconds?: number;
  /**
   * The origins `fetch` may send the access token to, e.g. "https://api.example.com".
   * `http:` only for a loopback host or with `allowInsecureHttp`. Default: none.
   */
  allowedOrigins?: string[];
  /** Lets `allowedOrigins` hold `http:` origins of other hosts, where the access token can be read on its way. */
  allowInsecureHttp?: boolean;
  /**
   * For several sessions over one store (browser tabs, processes): runs `run` while
   * holding a lock they share, gives it back when `run` has settled, and returns its
   * result.
   *
   * With a shared store, the store says who is signed in: `accessToken` and `signOut` act
   * on the session whose refresh token is in it, also when another tab has signed another
   * user in since. (`fetch` does not: it rejects with SignedOutError rather than send one
   * user's request as another.) An access token already in memory is used until it is about
   * to expire or is refused, also when another holder of the lock has signed out.
   */
  lock?: <T>(run: () => Promise<T>) => Promise<T>;
  /** What `fetch` sends with. It must honour `redirect: "manual"`. Default: the platform's. */
  fetch?: typeof globalThis.fetch;
  /** Milliseconds since the epoch, on the clock that `Tokens.expiresAt` was worked out with. Default: `Date.now`. */
  now?: () => number;
}

/** What is kept of the tokens, in memory. */
interface Held {
  accessToken: string;
  refreshToken: string;
  expiresAt: number;
  sessionId: string | undefined;
  /** Which session of this object's life the tokens are of: another number is another sign-in, whoever made it. */
  era: number;
  /** Whether the store has the refresh token too. */
  saved: boolean;
}

function isText(value: unknown): value is string {
  return typeof value === "string" && value !== "";
}

/** The tokens a session can go on with, or undefined when one is missing. The era is for the caller to set. */
function usable(tokens: Tokens): Held | undefined {
  if (typeof tokens !== "object" || tokens === null) return undefined;
  const { accessToken, refreshToken, expiresAt, sessionId } = tokens;
  if (!isText(accessToken) || !isText(refreshToken) || !Number.isFinite(expiresAt)) return undefined;
  return { accessToken, refreshToken, expiresAt, sessionId, era: 0, saved: false };
}

/**
 * The URL when it is an absolute http or https one, with no user name and no password in
 * it. The scheme is checked by itself because `origin` is not enough: that of
 * "blob:https://a.example/x" is "https://a.example".
 */
function webUrl(input: unknown): URL | undefined {
  if (typeof input !== "string" && !(input instanceof URL)) return undefined;
  let url: URL;
  try {
    url = new URL(input);
  } catch {
    return undefined;
  }
  const plain = (url.protocol === "https:" || url.protocol === "http:") && url.username === "" && url.password === "";
  return plain ? url : undefined;
}

function originOf(entry: unknown, allowInsecureHttp: boolean): string {
  const url = webUrl(entry);
  if (url === undefined || url.pathname !== "/" || url.search !== "" || url.hash !== "" || url.hostname.includes("*")) {
    throw new TypeError('allowedOrigins takes origins such as "https://api.example.com": a scheme, a host and a port');
  }
  assertSecureUrl(url, allowInsecureHttp, "an origin in allowedOrigins");
  return url.origin;
}

/** Whether the body can be sent a second time, after a 401. A stream cannot. */
function isReplayable(body: unknown): boolean {
  return (
    body === undefined ||
    body === null ||
    typeof body === "string" ||
    body instanceof URLSearchParams ||
    body instanceof ArrayBuffer ||
    ArrayBuffer.isView(body) ||
    body instanceof Blob ||
    body instanceof FormData
  );
}

/**
 * The session of one user on one device. There must be one Session for a store: two that
 * do not share a `lock` would each use the same refresh token, and the second use ends
 * the session.
 *
 * A refresh is never tried again by itself. After a failure that is not a refusal (no
 * connection, a time-out, 429, 5xx) the session is kept as it was, and the next call to
 * `accessToken` sends the same refresh token again. The limit of that: when Chabi did
 * exchange the token and only its answer was lost, the next call is a second use, and the
 * user has to sign in again.
 *
 * Do not call a session from inside its own store, lock or api: the call would wait for
 * itself.
 */
export class Session {
  readonly #api: SessionApi;
  readonly #store: TokenStore;
  readonly #skewMs: number;
  readonly #origins: ReadonlySet<string>;
  readonly #lock: SessionOptions["lock"];
  readonly #fetch: typeof globalThis.fetch | undefined;
  readonly #now: () => number;

  #held: Held | undefined;
  /** The era of the last session that began here. */
  #eras = 0;
  /**
   * Refresh tokens the store may still have and this session must not take from it: those
   * it used up, and what a store that could not be written still held of a session before.
   */
  readonly #spent = new Set<string>();
  /** The store could be neither written nor read, so what it holds is unknown. It is not read until it was written. */
  #storeUnknown = false;
  /** The end of the queue: settles when the last action has, and never rejects. */
  #last: Promise<unknown> = Promise.resolve();
  /** The last refresh that failed, for the callers that were already waiting for it. */
  #failure: { error: unknown } | undefined;

  constructor(options: SessionOptions) {
    const api = options?.api;
    if (typeof api?.refresh !== "function" || typeof api.logout !== "function") throw new TypeError("api must have refresh and logout");
    const skew = options.refreshSkewSeconds ?? 30;
    if (!Number.isFinite(skew) || skew < 0) throw new TypeError("refreshSkewSeconds must be a number of seconds, 0 or more");
    const origins = options.allowedOrigins ?? [];
    if (!Array.isArray(origins)) throw new TypeError("allowedOrigins must be a list");
    const store: unknown = options.store === undefined ? memoryStore() : options.store;
    for (const name of ["load", "save", "clear"] as const) {
      if (typeof (store as Partial<TokenStore> | null)?.[name] !== "function") throw new TypeError("store must have load, save and clear");
    }
    assertFunction(options.lock, "lock");
    assertFunction(options.fetch, "fetch");
    assertFunction(options.now, "now");
    this.#api = api;
    this.#store = store as TokenStore;
    this.#skewMs = skew * 1000;
    this.#origins = new Set(origins.map((entry) => originOf(entry, options.allowInsecureHttp === true)));
    this.#lock = options.lock;
    this.#fetch = options.fetch;
    this.#now = options.now ?? Date.now;
  }

  /**
   * Starts the session with the tokens of a sign-in, in place of the one before, which is
   * not signed out. When the store cannot save, this rejects with the store's error and
   * the new session works from memory. When the `lock` fails without having run what it was
   * given, the new tokens were not taken, and the session before is still the one held.
   */
  async adopt(tokens: Tokens): Promise<void> {
    const held = usable(tokens);
    if (held === undefined) throw new TypeError("adopt takes the tokens of a sign-in, with an access token, its expiry and a refresh token");
    await this.#exclusive(() => {
      held.era = ++this.#eras;
      return this.#keep(held);
    });
  }

  /**
   * An access token that is good for a while yet, refreshed when it has to be. Pass the
   * token an API just refused as `rejected` to get another one.
   *
   * Rejects with SignedOutError when there is no session, or when Chabi refused the
   * refresh token or has disabled the account (`cause.code` says which): the user has to
   * sign in again. So it does when Chabi's answer to the refresh has no usable tokens: the
   * token is used up. Any other rejection leaves the session as it was.
   */
  async accessToken(options: { rejected?: string } = {}): Promise<string> {
    return (await this.#current(options.rejected)).accessToken;
  }

  /** Whether there is a session to go on with, for example after a restart. Does not ask Chabi. */
  hasSession(): Promise<boolean> {
    return this.#exclusive(async () => (await this.#refreshToken()) !== undefined);
  }

  /**
   * Ends the session here first, and then at Chabi. A refresh that is running is waited
   * for: its new token is the one to revoke. When a step fails the others are still
   * taken, and the first failure is thrown at the end: when Chabi cannot be reached, the
   * tokens are gone from this device all the same. That holds for the lock too: when it
   * fails without having run the steps, they are taken without it.
   */
  signOut(): Promise<void> {
    const steps = async (): Promise<void> => {
      const failures: unknown[] = [];
      const step = async <T>(run: () => Promise<T>): Promise<T | undefined> => {
        try {
          return await run();
        } catch (error) {
          failures.push(error);
          return undefined;
        }
      };
      // Any refresh token of a session revokes it, a used one too, so memory will do when the store has none.
      const token = (await step(() => this.#refreshToken())) ?? this.#held?.refreshToken;
      this.#forget(token);
      await step(() => this.#clearStore());
      if (token !== undefined) await step(() => this.#api.logout(token));
      if (failures.length > 0) throw failures[0];
    };
    return this.#exclusive(steps, true);
  }

  /**
   * The platform's fetch with the access token, for an http or https URL whose origin is
   * in `allowedOrigins`. Any other URL, an `Authorization` header, or a body that cannot
   * be sent twice (a stream) is a TypeError before anything is sent. After a 401 the
   * token is refreshed and the request sent again, once.
   *
   * A redirect is not followed, wherever it leads: it rejects with ChabiUnavailableError.
   * Pass `redirect: "manual"` to get the redirect itself as the answer.
   *
   * The request is sent as the session held when `fetch` was called, or not at all: when
   * another one has taken its place by the time there is a token (another tab signed
   * another user in, or `adopt` was called), this rejects with SignedOutError before
   * anything is sent.
   *
   * There is no time limit but the one in `init.signal`. That signal does not stop a
   * refresh that is running.
   */
  async fetch(input: string | URL, init: RequestInit = {}): Promise<Response> {
    const caller = this.#held?.era; // read before anything is waited for
    const url = webUrl(input);
    if (url === undefined) throw new TypeError("fetch takes an absolute http or https URL, as a string or a URL, with no user name or password in it");
    if (!this.#origins.has(url.origin)) throw new TypeError(`the access token is not sent to ${url.origin}: it is not one of allowedOrigins`);
    const request: RequestInit = { ...init };
    let headers: Headers;
    try {
      headers = new Headers(request.headers);
    } catch {
      // The platform's error quotes the header's value.
      throw new TypeError("the headers hold a name or a value that cannot be sent");
    }
    if (headers.has("authorization")) throw new TypeError("fetch sets the Authorization header itself");
    // The token would reach the allowed origin's server and, there, whatever this names.
    const host = headers.get("host");
    if (host !== null && host !== url.host) throw new TypeError("the Host header of a request must be that of its URL");
    if (!isReplayable(request.body)) {
      throw new TypeError("the body must be one that can be sent twice: a string, URLSearchParams, an ArrayBuffer or a view of one, a Blob or FormData");
    }
    if (request.redirect === "follow") throw new TypeError('fetch does not follow redirects; use redirect: "manual" to handle one');

    request.signal?.throwIfAborted();
    const first = await this.#current();
    // What was asked for as one user is not done as another. A session that held nothing yet has no other.
    if (caller !== undefined && first.era !== caller) throw new SignedOutError();
    const response = await this.#send(url, request, headers, first.accessToken);
    if (response.status !== 401) return response;

    let next: Held;
    try {
      request.signal?.throwIfAborted();
      next = await this.#current(first.accessToken);
    } catch (error) {
      discard(response);
      throw error;
    }
    // Somebody else has signed in since: what the first user asked for is not done as the second.
    if (next.era !== first.era) return response;
    discard(response);
    return this.#send(url, request, headers, next.accessToken);
  }

  async #send(url: URL, request: RequestInit, from: Headers, accessToken: string): Promise<Response> {
    const authorization = `Bearer ${accessToken}`;
    assertHeader("Authorization", authorization);
    const headers = new Headers(from);
    headers.set("Authorization", authorization);
    // Called as a plain function: a browser's fetch refuses to be called as a method of another object.
    const doFetch = this.#fetch ?? globalThis.fetch;
    let response: Response;
    try {
      response = await doFetch(url.href, { ...request, headers, redirect: "manual" });
    } catch (cause) {
      if (request.signal?.aborted) throw request.signal.reason;
      // The origin only: a path or a query can hold a secret. The error keeps no more of `cause` than its name and code.
      throw new ChabiUnavailableError("unavailable", `${url.origin}: no answer`, { cause });
    }
    // With "manual" the application gets the redirect itself, but never the answer of one that was followed.
    if (response.redirected || (isRedirect(response) && request.redirect !== "manual")) {
      discard(response);
      throw new ChabiUnavailableError("unavailable", `${url.origin}: the answer was a redirect, which is not followed`);
    }
    return response;
  }

  /**
   * Runs `action` after every earlier one has settled, inside the lock when there is one.
   * With `regardless`, a lock that fails without having run it does not keep it from running.
   */
  #exclusive<T>(action: () => Promise<T>, regardless = false): Promise<T> {
    const lock = this.#lock;
    const result = this.#last.then(() => (lock === undefined ? action() : this.#locked(lock, action, regardless)));
    this.#last = result.then(
      () => undefined,
      () => undefined,
    );
    return result;
  }

  /**
   * Runs `action` inside the lock, once, and settles when both have: a lock that gives up
   * while the action is still running (a time limit, a stolen lock) must not let the next
   * action start beside it, and send the same refresh token. The lock's error is thrown,
   * and otherwise the outcome is the action's.
   */
  async #locked<T>(lock: NonNullable<SessionOptions["lock"]>, action: () => Promise<T>, regardless: boolean): Promise<T> {
    const state: { running?: Promise<T>; over: boolean } = { over: false };
    // A lock that has given up and runs it later all the same runs nothing: the queue has moved on.
    const run = (): Promise<T> => (state.over ? Promise.resolve(undefined as T) : (state.running ??= action()));
    try {
      await lock(run);
      if (state.running === undefined) throw new TypeError("the lock settled without running what it was given");
    } catch (error) {
      state.over = true;
      if (regardless) state.running ??= action();
      await state.running?.catch(() => undefined);
      throw error;
    }
    state.over = true;
    return state.running;
  }

  /** The tokens to use now: the held ones, or those of one refresh. */
  #current(rejected?: string): Promise<Held> {
    const known = this.#failure;
    return this.#exclusive(async () => {
      const held = this.#held;
      if (held !== undefined && held.accessToken !== rejected && held.expiresAt - this.#now() > this.#skewMs) return held;
      // A refresh failed while this call was waiting for it. Trying again here would be the
      // retry that is not made: its answer may be what was lost, and the token spent.
      if (this.#failure !== undefined && this.#failure !== known) throw this.#failure.error;
      return this.#refresh();
    });
  }

  async #refresh(): Promise<Held> {
    const before = this.#held;
    const token = await this.#refreshToken();
    if (token === undefined) {
      this.#held = undefined; // under a lock: another holder has signed out
      throw new SignedOutError();
    }
    let fresh: Held | undefined;
    try {
      fresh = usable(await this.#api.refresh(token));
    } catch (error) {
      // Chabi answered and used the token up, with nothing usable to go on with.
      if (usedTokenUp(error)) throw await this.#end(token, error as ChabiUnavailableError);
      if (!endsSession(error)) {
        this.#failure = { error };
        throw error;
      }
      throw await this.#end(token, error);
    }
    // The token was used and there is no next one.
    if (fresh === undefined) {
      throw await this.#end(token, new ChabiUnavailableError("invalid_response", "the refresh answer has no access token, expiry or refresh token"));
    }
    // The session goes on when Chabi names the same one; without a name on both sides, only
    // when the token was this session's own. Anything else is what another holder put in the store.
    const named = before?.sessionId !== undefined && fresh.sessionId !== undefined;
    const same = before !== undefined && (named ? fresh.sessionId === before.sessionId : token === before.refreshToken);
    fresh.era = same ? before.era : ++this.#eras;
    this.#spent.add(token);
    await this.#keep(fresh);
    return fresh;
  }

  /** Forgets a session that Chabi ended. A store that cannot be cleared changes nothing about that. */
  async #end(token: string, cause: ChabiApiError | ChabiUnavailableError): Promise<SignedOutError> {
    this.#forget(token);
    try {
      await this.#clearStore();
    } catch {
      // The token that stays behind is dead, and #spent keeps this session from sending it.
    }
    const error = new SignedOutError(cause);
    this.#failure = { error };
    return error;
  }

  #forget(token: string | undefined): void {
    this.#held = undefined;
    this.#failure = undefined;
    if (token !== undefined) this.#spent.add(token);
  }

  /** Empties the store. When it cannot be, what stays in it is not this session's, and is not taken from it later. */
  async #clearStore(): Promise<void> {
    try {
      await this.#store.clear();
    } catch (error) {
      try {
        const left: unknown = await this.#store.load();
        if (isText(left) && left !== this.#held?.refreshToken) this.#spent.add(left);
      } catch {
        this.#storeUnknown = true;
      }
      throw error;
    }
    this.#storeIsOurs();
  }

  /** The store was written: it holds what this session put there, or nothing. */
  #storeIsOurs(): void {
    this.#spent.clear();
    this.#storeUnknown = false;
  }

  /** Memory first, so that this run goes on when the store fails; then the store; only then is the access token handed out. */
  async #keep(fresh: Held): Promise<void> {
    this.#held = fresh;
    this.#failure = undefined;
    try {
      await this.#store.save(fresh.refreshToken);
      fresh.saved = true;
      this.#storeIsOurs();
    } catch (error) {
      // What the store still has is a used token, or another session's. Left there, the next start would send it.
      try {
        await this.#clearStore();
      } catch {
        // The first failure is the one worth reporting.
      }
      throw error;
    }
  }

  /**
   * The current refresh token. Under a lock another holder may have exchanged the one in
   * memory, so the store says, and memory only when the store could not save. What a store
   * that could not be written still held at that moment is never used.
   */
  async #refreshToken(): Promise<string | undefined> {
    const held = this.#held;
    if (held !== undefined && this.#lock === undefined) return held.refreshToken;
    if (this.#storeUnknown) return held?.refreshToken;
    const kept: unknown = await this.#store.load();
    if (isText(kept) && !this.#spent.has(kept)) return kept;
    return held !== undefined && !held.saved ? held.refreshToken : undefined;
  }
}
