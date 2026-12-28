import { generateKeyPairSync } from "node:crypto";

const cache = new Map();

/** A new RSA key pair: `{ privateKey, publicJwk }`, the public half as a JWK with `kty`, `n` and `e`. */
export function newRsaKey(bits = 2048) {
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: bits });
  return { privateKey, publicJwk: publicKey.export({ format: "jwk" }) };
}

/** One RSA key pair per size for the whole test run: generating one is the slow part of a test. */
export function rsaKey(bits = 2048) {
  let key = cache.get(bits);
  if (key === undefined) {
    key = newRsaKey(bits);
    cache.set(bits, key);
  }
  return key;
}
