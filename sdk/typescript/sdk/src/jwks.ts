/**
 * Which keys of a key set (the format of RFC 7517) may verify a token, and for which
 * algorithm. The rules are those of Chabi's own verifier (`src/jwt/jwks.go`). This file
 * decides only that; fetching and caching the set, and the signature check, are elsewhere.
 */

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
