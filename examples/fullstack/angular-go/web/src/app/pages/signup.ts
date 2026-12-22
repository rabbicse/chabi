import { ChangeDetectionStrategy, Component, inject, signal } from "@angular/core";
import { field, say } from "../api";
import { AppService } from "../app.service";

@Component({
  selector: "app-signup",
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="auth auth-single">
      <section class="auth-form">
        <header class="page-head">
          <h1>Create an account</h1>
          <p>Your name is optional.</p>
        </header>
        <form class="form" (submit)="submit($event)" novalidate>
          <label class="field">
            <span class="field-label">Name</span>
            <input name="name" autocomplete="name" />
          </label>
          <label class="field">
            <span class="field-label">Email</span>
            <input name="email" type="email" autocomplete="username" placeholder="ada@example.com" />
          </label>
          <label class="field">
            <span class="field-label">Password</span>
            <input name="password" type="password" autocomplete="new-password" />
          </label>
          <button type="submit" class="button button-block" [disabled]="busy()">Create account</button>
        </form>
      </section>
    </div>`,
})
export class SignUp {
  private readonly app = inject(AppService);
  protected readonly busy = signal(false);

  protected async submit(e: Event): Promise<void> {
    e.preventDefault();
    const form = new FormData(e.target as HTMLFormElement);
    this.busy.set(true);
    this.app.flash.set({});
    const r = await this.app.call<{ status: string }>("POST", "/bff/signup", {
      name: field(form, "name"),
      email: field(form, "email"),
      password: field(form, "password"),
    });
    this.busy.set(false);
    if (!r.ok) return this.app.flash.set({ error: say(r.code, r.details) });
    if (r.data.status === "check_email") {
      return this.app.go("/signin", { status: "Check your email to finish creating your account." });
    }
    await this.app.refresh();
    this.app.go("/dashboard");
  }
}
