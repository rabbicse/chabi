/**
 * Where a session keeps its refresh token. The access token is held in memory only and
 * never goes to a store.
 *
 * New, not independently reviewed, not published yet.
 */

export interface TokenStore {
  /** The kept refresh token, or null when there is none. */
  load(): Promise<string | null>;
  /** Keeps this refresh token in place of the one before. */
  save(refreshToken: string): Promise<void>;
  clear(): Promise<void>;
}

/** A store that keeps the refresh token in memory: it is gone when the process or the page is. */
export function memoryStore(): TokenStore {
  let kept: string | null = null;
  return {
    async load() {
      return kept;
    },
    async save(refreshToken) {
      kept = refreshToken;
    },
    async clear() {
      kept = null;
    },
  };
}
