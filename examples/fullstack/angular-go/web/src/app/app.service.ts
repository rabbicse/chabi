import { HttpClient, HttpErrorResponse, HttpHeaders } from "@angular/common/http";
import { Injectable, inject, signal } from "@angular/core";
import { NavigationStart, Router } from "@angular/router";
import { firstValueFrom } from "rxjs";
import { endsSession, say, type Details, type Info, type Me, type Result } from "./api";

export type Flash = { status?: string; error?: string };

/** Everything the pages share: the signed-in user, the notices and the only way to call the backend. */
@Injectable({ providedIn: "root" })
export class AppService {
  private readonly http = inject(HttpClient);
  private readonly router = inject(Router);

  /** undefined while the first answer is pending, null when signed out. */
  readonly viewer = signal<Me | null | undefined>(undefined);
  readonly info = signal<Info | null>(null);
  readonly flash = signal<Flash>({});

  private pending: Flash | undefined;
  private first: Promise<void> | undefined;

  constructor() {
    // A notice belongs to the navigation that set it; any other navigation clears it.
    this.router.events.subscribe((e) => {
      if (e instanceof NavigationStart) {
        this.flash.set(this.pending ?? {});
        this.pending = undefined;
      }
    });
  }

  /** Resolves once the first /bff/me answer is in. Route guards wait on it. */
  ready(): Promise<void> {
    this.first ??= (async () => {
      void this.call<Info>("GET", "/bff/info").then((r) => r.ok && this.info.set(r.data));
      await this.refresh();
    })();
    return this.first;
  }

  async call<T = unknown>(method: string, path: string, body?: unknown): Promise<Result<T>> {
    // Every /bff request carries the JSON content type, bodiless ones too: the backend
    // answers 403 to a state-changing request without it (CONTRACT 4.1 rule 2).
    const headers = new HttpHeaders({ Accept: "application/json", "Content-Type": "application/json" });
    let status: number;
    let text: string | null;
    try {
      const res = await firstValueFrom(this.http.request(method, path, {
        body: body === undefined ? undefined : JSON.stringify(body),
        headers,
        observe: "response",
        responseType: "text",
        withCredentials: false,
      }));
      status = res.status;
      text = res.body;
    } catch (e) {
      if (!(e instanceof HttpErrorResponse) || e.status === 0) return { ok: false, status: 0, code: "chabi_unavailable" };
      status = e.status;
      text = typeof e.error === "string" ? e.error : null;
    }
    if (status === 204) return { ok: true, status, data: undefined as T };
    let json: unknown = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      // not JSON: handled below
    }
    if (status >= 200 && status < 300) return { ok: true, status, data: json as T };
    const err = (json as { error?: { code?: unknown; details?: unknown } } | null)?.error;
    const code = typeof err?.code === "string" ? err.code : "internal_error";
    const details = err && typeof err.details === "object" && err.details !== null ? (err.details as Details) : undefined;
    return { ok: false, status, code, details };
  }

  /** Reloads the signed-in user from the server. */
  async refresh(): Promise<Me | null> {
    const r = await this.call<Me>("GET", "/bff/me");
    const me = r.ok ? r.data : null;
    this.viewer.set(me);
    return me;
  }

  /** Navigates, showing the notice on the page it lands on. */
  go(to: string, f: Flash = {}): void {
    if (this.router.url.split("?")[0] === to) {
      this.flash.set(f);
      return;
    }
    this.pending = f;
    void this.router.navigateByUrl(to);
  }

  /** Shows the fixed text for an error, or ends the session when the code says it is over. */
  fail(code: string, details?: Details): void {
    if (endsSession(code)) {
      this.viewer.set(null);
      this.go("/signin", { status: "Your session ended. Sign in again." });
    } else {
      this.flash.set({ error: say(code, details) });
    }
  }

  async signOut(): Promise<void> {
    await this.call("POST", "/bff/signout");
    this.viewer.set(null);
    this.go("/signin", { status: "You are signed out." });
  }
}
