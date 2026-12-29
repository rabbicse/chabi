import { ChangeDetectionStrategy, Component } from "@angular/core";
import { RouterLink } from "@angular/router";

@Component({
  selector: "app-not-found",
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [RouterLink],
  template: `
    <section class="panel stack">
      <h1>Not found</h1>
      <p>There is no page at this address.</p>
      <p><a routerLink="/">Back to the start page</a></p>
    </section>`,
})
export class NotFound {}
