import { ChangeDetectionStrategy, Component, inject } from "@angular/core";
import { RouterLink } from "@angular/router";
import { AppService } from "../app.service";

@Component({
  selector: "app-home",
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [RouterLink],
  template: `
    <section class="home">
      <div>
        <h1>Chabi notes</h1>
        <p class="lead">
          A small notes app that signs people in with Chabi. This page is Angular; a Go server
          behind it keeps the tokens, so this page's JavaScript never sees one.
        </p>
        <div class="actions">
          @if (app.viewer()) {
            <a routerLink="/dashboard" class="button">Dashboard</a>
          } @else {
            <a routerLink="/signin" class="button">Sign in</a>
            <a routerLink="/signup" class="button button-secondary">Create account</a>
          }
        </div>
      </div>
    </section>`,
})
export class Home {
  protected readonly app = inject(AppService);
}
