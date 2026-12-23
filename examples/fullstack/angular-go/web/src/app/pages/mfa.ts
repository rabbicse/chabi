import { ChangeDetectionStrategy, Component, inject, signal } from "@angular/core";
import { field, say } from "../api";
import { AppService } from "../app.service";

@Component({
  selector: "app-mfa",
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="auth auth-single">
      <section class="auth-form">
        <header class="page-head">
          <h1>Two-step sign-in</h1>
          <p>Enter the code from your authenticator app, or one of your recovery codes.</p>
        </header>
        <form class="form" (submit)="submit($event)" novalidate>
          <label class="field">
            <span class="field-label">Code</span>
            <input name="code" autocomplete="one-time-code" />
          </label>
          <button type="submit" class="button button-block" [disabled]="busy()">Sign in</button>
        </form>
      </section>
    </div>`,
})
export class Mfa {
  private readonly app = inject(AppService);
  protected readonly busy = signal(false);

  protected async submit(e: Event): Promise<void> {
    e.preventDefault();
    const form = new FormData(e.target as HTMLFormElement);
    this.busy.set(true);
    this.app.flash.set({});
    const r = await this.app.call("POST", "/bff/signin/mfa", { code: field(form, "code") });
    this.busy.set(false);
    if (!r.ok) return this.app.flash.set({ error: say(r.code, r.details) });
    await this.app.refresh();
    this.app.go("/dashboard");
  }
}
