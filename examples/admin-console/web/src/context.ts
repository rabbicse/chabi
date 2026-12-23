import { createContext, useContext } from "react";
import type { Details, Me } from "./api";

export type Flash = { status?: string; error?: string };

export type AppContext = {
  viewer: Me | null;
  /** Asks the backend again who is signed in (it rechecks the admin role live). */
  refresh: () => Promise<Me | null>;
  go: (to: string, flash?: Flash) => void;
  flash: (flash: Flash) => void;
  /** Shows the fixed text for an error, or ends the session when the code says it is over. */
  fail: (code: string, details?: Details) => void;
};

export const App = createContext<AppContext | null>(null);

export function useApp(): AppContext {
  const ctx = useContext(App);
  if (!ctx) throw new Error("no app context");
  return ctx;
}
