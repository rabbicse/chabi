import { ChangeDetectionStrategy, Component, OnInit, inject, signal } from "@angular/core";
import { has, when, type Note } from "../api";
import { field } from "../api";
import { AppService } from "../app.service";
import { Icon } from "../icon";

@Component({
  selector: "app-dashboard",
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [Icon],
  template: `
    @if (app.viewer(); as me) {
      <header class="page-head">
        <h1>Notes</h1>
        <p>Your notes, and what your account is allowed to do with them.</p>
      </header>
      <div class="dash">
        <section class="panel stack" aria-labelledby="list-heading">
          <div class="panel-head">
            <h2 id="list-heading">Shared list</h2>
            @if (notes(); as n) {
              <span class="count">{{ n.length }} {{ n.length === 1 ? "note" : "notes" }}</span>
            }
          </div>
          @if (can(me.permissions, "notes:write")) {
            <form class="composer" (submit)="add($event)" novalidate>
              <label class="sr-only" for="note-text">New note</label>
              <textarea id="note-text" name="text" rows="2" placeholder="Write a note…"></textarea>
              <div class="composer-foot">
                <span class="small muted">Up to 500 characters.</span>
                <button type="submit" class="button button-small" [disabled]="busy()">Add note</button>
              </div>
            </form>
          }
          @if (can(me.permissions, "notes:read")) {
            <ul class="notes" aria-label="Notes">
              @for (n of notes() ?? []; track n.id) {
                <li class="note">
                  <div>
                    <div class="note-meta">
                      <span class="note-author">{{ n.author }}</span>
                      <time [attr.datetime]="n.created_at">{{ when(n.created_at) }}</time>
                    </div>
                    <!-- Interpolation escapes text: a note containing markup is shown as text. -->
                    <p class="note-text">{{ n.text }}</p>
                  </div>
                  @if (n.can_delete) {
                    <button type="button" class="text-button danger" (click)="remove(n.id)">
                      <app-icon name="trash" />
                      Delete
                    </button>
                  }
                </li>
              }
            </ul>
            @if (notes()?.length === 0) {
              <p class="empty">Nothing here yet.</p>
            }
          }
        </section>

        <aside class="panel access" aria-labelledby="access-heading">
          <h2 id="access-heading">Your access</h2>
          <dl class="facts">
            <div><dt>Name</dt><dd>{{ me.name || "none" }}</dd></div>
            <div><dt>Email</dt><dd>{{ me.email }}</dd></div>
            <div>
              <dt>Roles</dt>
              <dd>
                <ul class="pills" aria-label="Roles">
                  @for (r of me.roles; track r) { <li class="pill">{{ r }}</li> }
                </ul>
                @if (me.roles.length === 0) { <span class="muted">none yet</span> }
              </dd>
            </div>
            <div>
              <dt>Permissions</dt>
              <dd>
                <ul class="pills" aria-label="Permissions">
                  @for (p of me.permissions; track p) { <li class="pill">{{ p }}</li> }
                </ul>
                @if (me.permissions.length === 0) { <span class="muted">none yet</span> }
              </dd>
            </div>
          </dl>
        </aside>
      </div>
    }`,
})
export class Dashboard implements OnInit {
  protected readonly app = inject(AppService);
  protected readonly notes = signal<Note[] | null>(null);
  protected readonly busy = signal(false);
  protected readonly can = has;
  protected readonly when = when;

  ngOnInit(): void {
    if (has(this.app.viewer()?.permissions, "notes:read")) void this.load();
    else this.app.flash.set({ error: "No role yet: you cannot read notes." });
  }

  private async load(): Promise<void> {
    const r = await this.app.call<{ items: Note[] }>("GET", "/bff/notes");
    if (r.ok) this.notes.set(r.data.items);
    else this.app.fail(r.code, r.details);
  }

  protected async add(e: Event): Promise<void> {
    e.preventDefault();
    const form = e.target as HTMLFormElement;
    const text = field(new FormData(form), "text");
    this.busy.set(true);
    this.app.flash.set({});
    const r = await this.app.call("POST", "/bff/notes", { text });
    this.busy.set(false);
    if (!r.ok) return this.app.fail(r.code, r.details);
    form.reset();
    await this.load();
  }

  protected async remove(id: string): Promise<void> {
    this.app.flash.set({});
    const r = await this.app.call("DELETE", `/bff/notes/${encodeURIComponent(id)}`);
    if (!r.ok) return this.app.fail(r.code, r.details);
    await this.load();
  }
}
