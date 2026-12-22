import { ChangeDetectionStrategy, Component, OnInit, inject, signal } from "@angular/core";
import { field } from "../api";
import { AppService } from "../app.service";

type MfaState = { enabled: boolean; recovery_codes_left: number };

@Component({
  selector: "app-security",
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <header class="page-head">
      <h1>Security</h1>
      <p>Add a second step to signing in with an authenticator app.</p>
    </header>
    <section class="panel stack">
      @if (mfa(); as m) {
        <p><strong>{{ m.enabled ? "Two-step sign-in is on" : "Two-step sign-in is off" }}</strong></p>
        @if (m.enabled) {
          <p>Recovery codes left: {{ m.recovery_codes_left }}</p>
        }
      }
      @if (codes(); as list) {
        <ul class="recovery" aria-label="Recovery codes">
          @for (c of list; track c) { <li><code>{{ c }}</code></li> }
        </ul>
      }
      @if (mfa(); as m) {
        @if (!m.enabled && secret() === null) {
          <form class="form" (submit)="begin($event)" novalidate>
            <label class="field">
              <span class="field-label">Password</span>
              <input name="password" type="password" autocomplete="current-password" />
            </label>
            <button type="submit" class="button" [disabled]="busy()">Turn on</button>
          </form>
        }
        @if (!m.enabled && secret() !== null) {
          <form class="form" (submit)="confirm($event)" novalidate>
            <p>Add this key to your authenticator app (enter it by hand, as a time-based key):</p>
            <code class="secret" aria-label="Authenticator secret">{{ secret() }}</code>
            <label class="field">
              <span class="field-label">Code</span>
              <input name="code" inputmode="numeric" autocomplete="one-time-code" />
            </label>
            <button type="submit" class="button" [disabled]="busy()">Confirm</button>
          </form>
        }
      }
    </section>`,
})
export class Security implements OnInit {
  private readonly app = inject(AppService);
  protected readonly mfa = signal<MfaState | null>(null);
  protected readonly secret = signal<string | null>(null);
  protected readonly codes = signal<string[] | null>(null);
  protected readonly busy = signal(false);

  ngOnInit(): void {
    void this.load();
  }

  private async load(): Promise<void> {
    const r = await this.app.call<MfaState>("GET", "/bff/mfa");
    if (r.ok) this.mfa.set(r.data);
    else this.app.fail(r.code, r.details);
  }

  protected async begin(e: Event): Promise<void> {
    e.preventDefault();
    const password = field(new FormData(e.target as HTMLFormElement), "password");
    this.busy.set(true);
    this.app.flash.set({});
    const r = await this.app.call<{ secret: string }>("POST", "/bff/mfa/totp", { password });
    this.busy.set(false);
    if (!r.ok) return this.app.fail(r.code, r.details);
    this.secret.set(r.data.secret);
  }

  protected async confirm(e: Event): Promise<void> {
    e.preventDefault();
    const code = field(new FormData(e.target as HTMLFormElement), "code");
    this.busy.set(true);
    this.app.flash.set({});
    const r = await this.app.call<{ recovery_codes: string[] }>("POST", "/bff/mfa/totp/confirm", { code });
    this.busy.set(false);
    if (!r.ok) return this.app.fail(r.code, r.details);
    this.secret.set(null);
    this.codes.set(r.data.recovery_codes);
    this.app.flash.set({ status: "Two-step sign-in is on. Save these recovery codes now: they are shown once." });
    await this.load();
  }
}
