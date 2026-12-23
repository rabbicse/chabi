import { ChangeDetectionStrategy, Component, inject, signal } from "@angular/core";
import { RouterLink } from "@angular/router";
import { field, say } from "../api";
import { AppService } from "../app.service";

@Component({
  selector: "app-signin",
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [RouterLink],
  template: `
    <div class="auth auth-single">
      <section class="auth-form">
        <header class="page-head">
          <h1>Sign in</h1>
          <p>Welcome back. Use the email and password you registered with.</p>
        </header>
        <form class="form" (submit)="submit($event)" novalidate>
          <label class="field">
            <span class="field-label">Email</span>
            <input name="email" type="email" autocomplete="username" placeholder="ada@example.com" />
          </label>
          <label class="field">
            <span class="field-label">Password</span>
            <input name="password" type="password" autocomplete="current-password" />
          </label>
          <button type="submit" class="button button-block" [disabled]="busy()">Sign in</button>
        </form>
        <p class="auth-switch">New here? <a routerLink="/signup">Create account</a></p>
      </section>
    </div>`,
})
export class SignIn {
  private readonly app = inject(AppService);
  protected readonly busy = signal(false);

  protected async submit(e: Event): Promise<void> {
    e.preventDefault();
    const form = new FormData(e.target as HTMLFormElement);
    this.busy.set(true);
    this.app.flash.set({});
    const r = await this.app.call<{ status: string }>("POST", "/bff/signin", {
      email: field(form, "email"),
      password: field(form, "password"),
    });
    this.busy.set(false);
    if (!r.ok) return this.app.flash.set({ error: say(r.code, r.details) });
    if (r.data.status === "mfa_required") return this.app.go("/signin/mfa");
    await this.app.refresh();
    this.app.go("/dashboard");
  }
}
