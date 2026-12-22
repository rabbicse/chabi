import { ChangeDetectionStrategy, Component, inject } from "@angular/core";
import { RouterLink, RouterLinkActive, RouterOutlet } from "@angular/router";
import { transportLabel } from "./api";
import { AppService } from "./app.service";
import { BrandMark, Icon } from "./icon";

@Component({
  selector: "app-root",
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [RouterLink, RouterLinkActive, RouterOutlet, Icon, BrandMark],
  template: `
    <a href="#main" class="skip">Skip to content</a>
    <header class="topbar">
      <div class="topbar-inner">
        <a routerLink="/" class="brand"><app-brand-mark />Chabi Notes</a>
        @if (app.viewer(); as me) {
          <nav aria-label="Main" class="nav">
            @for (l of links; track l[0]) {
              <a [routerLink]="l[0]" class="nav-link" routerLinkActive ariaCurrentWhenActive="page">{{ l[1] }}</a>
            }
          </nav>
        }
        <div class="account">
          <span class="badge" data-testid="transport">{{ label() }}</span>
          @if (app.viewer(); as me) {
            <span class="account-email">{{ me.email }}</span>
            <button type="button" class="button button-small button-bar" (click)="app.signOut()">Sign out</button>
          }
        </div>
      </div>
    </header>
    <main id="main">
      <div class="page">
        <div class="region" role="status">
          @if (app.flash().status; as s) {
            <p class="alert alert-info"><app-icon name="info" /><span>{{ s }}</span></p>
          }
        </div>
        <div class="region" role="alert">
          @if (app.flash().error; as e) {
            <p class="alert alert-error"><app-icon name="alert" /><span>{{ e }}</span></p>
          }
        </div>
        <router-outlet />
      </div>
    </main>
    <footer class="footer">
      <div class="footer-inner">
        <span>Example application for <a href="https://github.com/rabbicse/chabi">Chabi</a>.</span>
        <span>Tokens never reach this page's JavaScript.</span>
      </div>
    </footer>`,
})
export class Root {
  protected readonly app = inject(AppService);
  protected readonly links = [["/dashboard", "Dashboard"], ["/sessions", "Sessions"], ["/security", "Security"], ["/reports", "Reports"]];
  protected label(): string {
    const i = this.app.info();
    return i ? transportLabel(i.transport) : "";
  }
}
