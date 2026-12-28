/**
 * The part of Node's `node:crypto` that refresh-gate.ts uses. The package has no
 * `@types/node`, and its own declaration files do not mention this module.
 */
declare module "node:crypto" {
  export function createHash(algorithm: "sha256"): {
    update(data: string): { digest(encoding: "base64url"): string };
  };
}
