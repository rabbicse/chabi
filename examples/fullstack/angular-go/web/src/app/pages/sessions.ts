import { ChangeDetectionStrategy, Component, OnInit, inject, signal } from "@angular/core";
import { when, type SessionItem } from "../api";
import { AppService } from "../app.service";

@Component({
  selector: "app-sessions",
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <header class="page-head">
      <h1>Sessions</h1>
      <p>Each sign-in is a session. Ending one signs that browser out.</p>
    </header>
    <section class="panel">
      <ul class="list" aria-label="Sessions">
        @for (s of items() ?? []; track s.id) {
          <li>
            <div class="meta">
              <span>{{ s.user_agent || "unknown device" }}</span>
              <span class="small">{{ s.ip }} · {{ when(s.created_at) }}</span>
            </div>
            @if (s.current) {
              <span class="pill pill-ok">This browser</span>
            } @else {
              <button type="button" class="text-button danger" (click)="end(s.id)">End session</button>
            }
          </li>
        }
      </ul>
    </section>`,
})
export class Sessions implements OnInit {
  private readonly app = inject(AppService);
  protected readonly items = signal<SessionItem[] | null>(null);
  protected readonly when = when;

  ngOnInit(): void {
    void this.load();
  }

  private async load(): Promise<void> {
    const r = await this.app.call<{ items: SessionItem[] }>("GET", "/bff/sessions");
    if (r.ok) this.items.set(r.data.items);
    else this.app.fail(r.code, r.details);
  }

  protected async end(id: string): Promise<void> {
    this.app.flash.set({});
    const r = await this.app.call("DELETE", `/bff/sessions/${encodeURIComponent(id)}`);
    if (!r.ok) return this.app.fail(r.code, r.details);
    this.app.flash.set({ status: "Session ended." });
    await this.load();
  }
}
