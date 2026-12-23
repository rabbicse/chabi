import { ChangeDetectionStrategy, Component, OnInit, inject, signal } from "@angular/core";
import { has } from "../api";
import { AppService } from "../app.service";

type Report = { notes: number; authors: { email: string; count: number }[] };

@Component({
  selector: "app-reports",
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <header class="page-head">
      <h1>Reports</h1>
    </header>
    @if (report(); as r) {
      <section class="panel stack">
        <p>Notes: {{ r.notes }}</p>
        <ul class="list" aria-label="Authors">
          @for (a of r.authors; track a.email) { <li>{{ a.email }}: {{ a.count }}</li> }
        </ul>
      </section>
    }`,
})
export class Reports implements OnInit {
  private readonly app = inject(AppService);
  protected readonly report = signal<Report | null>(null);

  ngOnInit(): void {
    if (!has(this.app.viewer()?.roles, "editor")) {
      this.app.flash.set({ error: "Only editors can see reports." });
      return;
    }
    void this.app.call<Report>("GET", "/bff/reports").then((r) => {
      if (r.ok) this.report.set(r.data);
      else if (r.code === "forbidden") this.app.flash.set({ error: "Only editors can see reports." });
      else this.app.fail(r.code, r.details);
    });
  }
}
