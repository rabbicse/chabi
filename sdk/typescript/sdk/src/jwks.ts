/**
 * Which keys of a key set (the format of RFC 7517) may verify a token, and for which
 * algorithm. The rules are those of Chabi's own verifier (`src/jwt/jwks.go`). This file
 * decides that, and fetches and caches the set (KeyCache) as Chabi's own guard does
 * (`src/guard/guard.go`). The signature check is elsewhere.
 */
import { KeysUnavailableError, safeCause } from "./errors.js";
import { assertSecureUrl, readBody } from "./http.js";

export type Algorithm = "RS256" | "RS384" | "RS512";

/** The algorithms the SDK verifies. Nothing else is accepted, whatever a key or a token says. */
export const ALGORITHMS: readonly Algorithm[] = Object.freeze(["RS256", "RS384", "RS512"] as const);

/** A modulus under this many bits is not used. */
const MIN_MODULUS_BITS = 2048;

export interface KeySet {
  /** How many usable keys the set holds; a key published for two algorithms counts twice. */
  readonly size: number;
  /**
   * The key published for exactly this key ID and algorithm; else the key with this ID
   * that names no algorithm; else undefined. A key that names an algorithm is never
   * returned for another one.
   */
  find(kid: string, alg: Algorithm): JsonWebKey | undefined;
}

function isAlgorithm(value: unknown): value is Algorithm {
  return (ALGORITHMS as readonly unknown[]).includes(value);
}

/** The bytes of an unpadded base64url string, or undefined when it is not one. */
function decodeBase64Url(value: unknown): Uint8Array | undefined {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value) || value.length % 4 === 1) return undefined;
  let binary: string;
  try {
    binary = atob(value.replace(/-/g, "+").replace(/_/g, "/"));
  } catch {
    return undefined;
  }
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

/** The length in bits of a big-endian number: leading zero bytes and bits do not count. */
function bitLength(bytes: Uint8Array): number {
  let first = 0;
  while (first < bytes.length && bytes[first] === 0) first++;
  if (first === bytes.length) return 0;
  return (bytes.length - first - 1) * 8 + (32 - Math.clz32(bytes[first]!));
}

/** A public exponent as Chabi accepts it: one to four bytes, odd, and at least 3. */
function usableExponent(bytes: Uint8Array): boolean {
  if (bytes.length === 0 || bytes.length > 4) return false;
  let e = 0;
  for (const byte of bytes) e = e * 256 + byte;
  return e >= 3 && e % 2 === 1;
}

/**
 * The usable keys of a key set. An entry is left out unless it is an RSA key with a key
 * ID, meant for signatures (`use` absent or "sig"), published for no algorithm or one of
 * ALGORITHMS, with a modulus of 2048 bits or more and a sound exponent. Anything that is
 * not `{ keys: [...] }` gives an empty set.
 *
 * Only `kty`, `n`, `e` and `alg` of an entry are kept, so a private member that a set
 * should never hold is not handed on to the code that imports the key.
 */
export function usableKeys(jwks: unknown): KeySet {
  // kid → algorithm ("" for a key that names none) → key.
  const keys = new Map<string, Map<string, JsonWebKey>>();
  let size = 0;

  const entries = typeof jwks === "object" && jwks !== null ? (jwks as { keys?: unknown }).keys : undefined;
  for (const entry of Array.isArray(entries) ? entries : []) {
    if (typeof entry !== "object" || entry === null || Array.isArray(entry)) continue;
    const { kty, kid, use, alg, n, e } = entry as Record<string, unknown>;
    if (kty !== "RSA") continue;
    if (typeof kid !== "string" || kid === "") continue;
    if (use !== undefined && use !== "sig") continue;
    if (alg !== undefined && !isAlgorithm(alg)) continue;
    const modulus = decodeBase64Url(n);
    const exponent = decodeBase64Url(e);
    if (modulus === undefined || exponent === undefined) continue;
    if (bitLength(modulus) < MIN_MODULUS_BITS) continue;
    if (!usableExponent(exponent)) continue;

    const key: JsonWebKey = { kty: "RSA", n: n as string, e: e as string };
    if (alg !== undefined) key.alg = alg;
    let byAlgorithm = keys.get(kid);
    if (byAlgorithm === undefined) {
      byAlgorithm = new Map();
      keys.set(kid, byAlgorithm);
    }
    // A repeated (kid, alg) replaces the earlier entry, as in src/jwt/jwks.go.
    if (!byAlgorithm.has(alg ?? "")) size++;
    byAlgorithm.set(alg ?? "", key);
  }

  return {
    size,
    find(kid, alg) {
      if (!isAlgorithm(alg)) return undefined;
      const byAlgorithm = keys.get(kid);
      const key = byAlgorithm?.get(alg) ?? byAlgorithm?.get("");
      return key === undefined ? undefined : { ...key };
    },
  };
}

/**
 * Once there are keys, two fetches of the key set are at least this far apart, whether
 * the last one worked or not: a token with a made-up key ID cannot make the SDK call
 * Chabi more often than this.
 */
export const MIN_REFETCH_MS = 30_000;

export interface KeyCacheOptions {
  /** Where the key set is served. */
  url: string;
  fetch?: typeof globalThis.fetch;
  /** How long fetched keys are used without asking again. */
  cacheTtlMs: number;
  /** The time limit of one fetch, the reading of its answer included. */
  timeoutMs: number;
  /** How long a caller whose key is known but stale waits for a fetch before it uses the old key. */
  staleWaitMs: number;
  allowInsecureHttp: boolean;
  /** The time in milliseconds. */
  now: () => number;
}

/**
 * The key set of one Chabi, fetched when it is needed and kept.
 *
 * A fetch belongs to the cache, not to the caller that started it: every caller that
 * needs one waits for the same one, and it has its own time limit. A fetch that fails
 * changes nothing, so keys that are already known keep working while Chabi is down.
 */
export class KeyCache {
  readonly #url: URL;
  readonly #fetch: typeof globalThis.fetch | undefined;
  readonly #cacheTtlMs: number;
  readonly #timeoutMs: number;
  readonly #staleWaitMs: number;
  readonly #now: () => number;

  /** The keys of the last fetch that worked; undefined until one has. */
  #keys: KeySet | undefined;
  /** When #keys was fetched. */
  #fetchedAt = 0;
  /** When the last fetch ended, whether it worked or not. */
  #attemptedAt = 0;
  /** The fetch that is running. It never rejects. */
  #running: Promise<void> | undefined;
  /** Why the last fetch failed, as a stand-in (see safeCause); undefined when it gave no error. */
  #failure: Error | undefined;

  constructor(options: KeyCacheOptions) {
    let url: URL;
    try {
      url = new URL(options.url);
    } catch {
      throw new TypeError("the JWKS URL is not a URL");
    }
    if (url.username !== "" || url.password !== "") throw new TypeError("the JWKS URL must not hold a user name or a password");
    assertSecureUrl(url, options.allowInsecureHttp === true, "the JWKS URL");
    this.#url = url;
    // Read once and called as a plain function: a browser's fetch refuses to be called as a method of another object.
    this.#fetch = options.fetch;
    this.#cacheTtlMs = options.cacheTtlMs;
    this.#timeoutMs = options.timeoutMs;
    this.#staleWaitMs = options.staleWaitMs;
    this.#now = options.now;
  }

  /**
   * The key published for this key ID and algorithm, or undefined when the key set has
   * none. Rejects with KeysUnavailableError only when there are no keys at all and they
   * could not be fetched.
   */
  async key(kid: string, alg: Algorithm): Promise<JsonWebKey | undefined> {
    // Everything up to the first await runs without another caller in between: the
    // decision to fetch and the start of the fetch cannot be made twice.
    const now = this.#now();
    const cached = this.#keys?.find(kid, alg);
    if (cached !== undefined && since(now, this.#fetchedAt) < this.#cacheTtlMs) return cached;

    if (this.#running === undefined && (this.#keys === undefined || since(now, this.#attemptedAt) >= MIN_REFETCH_MS)) {
      this.#running = this.#refresh();
    }
    const running = this.#running;
    // No fetch is due yet: the answer is what the cache holds.
    if (running === undefined) return cached;

    if (cached !== undefined) {
      // The key is known but old. The fetch gets a short while; then the old key is used.
      const staleWaitMs = this.#staleWaitMs;
      const ended = await new Promise<boolean>((resolve) => {
        const timer = setTimeout(() => resolve(false), staleWaitMs);
        void running.then(() => {
          clearTimeout(timer);
          resolve(true);
        });
      });
      if (!ended) return cached;
    } else {
      await running;
    }

    if (this.#keys === undefined) {
      throw new KeysUnavailableError(undefined, this.#failure === undefined ? undefined : { cause: this.#failure });
    }
    return this.#keys.find(kid, alg);
  }

  /** Starts a fetch. What it returns settles, never rejects, once the cache holds the outcome. */
  #refresh(): Promise<void> {
    // The outcome is recorded in a `then`, which runs later even when #load fails at
    // once: #running is assigned by then, so it is cleared after it is set and not before.
    return this.#load().then(
      (keys) => {
        this.#attemptedAt = this.#fetchedAt = this.#now();
        this.#keys = keys;
        this.#failure = undefined;
        this.#running = undefined;
      },
      (failure: unknown) => {
        // The keys stay as they are.
        this.#attemptedAt = this.#now();
        this.#failure = failure === undefined ? undefined : safeCause(failure);
        this.#running = undefined;
      },
    );
  }

  /** Fetches the key set. Rejects with what fetch threw, or with undefined when the answer is not a key set. */
  async #load(): Promise<KeySet> {
    const doFetch = this.#fetch ?? globalThis.fetch;
    const response = await doFetch(this.#url, {
      method: "GET",
      headers: { Accept: "application/json" },
      // As for every call of the SDK: a redirect is somebody else answering.
      redirect: "error",
      // The fetch's own limit. No caller can cancel it, because others may be waiting for it.
      signal: AbortSignal.timeout(this.#timeoutMs),
    });
    if (response.status !== 200) {
      await response.body?.cancel().catch(() => undefined);
      throw undefined;
    }
    const text = await readBody(response);
    if (text === undefined) throw undefined; // over MAX_BODY_BYTES
    let answer: unknown;
    try {
      answer = JSON.parse(text);
    } catch {
      throw undefined;
    }
    if (typeof answer !== "object" || answer === null || Array.isArray(answer)) throw undefined;
    return usableKeys(answer);
  }
}

/** The time from `then` to `now`. A clock that was set back counts as any length of time, so nothing waits for it to catch up. */
function since(now: number, then: number): number {
  const elapsed = now - then;
  return elapsed >= 0 ? elapsed : Infinity;
}
