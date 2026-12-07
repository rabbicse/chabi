import { ChabiOpaqueError } from "./errors.js";

/** The record suite number Chabi stores with every OPAQUE record. */
export const SUITE = 1 as const;

/**
 * Argon2id key stretching, passed explicitly so a change to a preset in the
 * library can never silently change every record: t=3, m=65536 KiB, p=4.
 */
export const KEY_STRETCHING = Object.freeze({
  "argon2id-custom": Object.freeze({ iterations: 3 as const, memory: 65536 as const, parallelism: 4 as const }),
});

/** NFC-normalizes a password so composed and decomposed accents open the same record. */
export function normalizePassword(password: string): string {
  if (password === "") {
    throw new ChabiOpaqueError(400, "invalid_input", "The password must not be empty.");
  }
  return password.normalize("NFC");
}
