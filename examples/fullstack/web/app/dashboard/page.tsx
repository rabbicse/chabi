import { Icon } from "@/components/Icon";
import { Notice } from "@/components/Notice";
import { api, type Note } from "@/lib/api";
import { requireViewer, sessionEnded } from "@/lib/auth";
import { can, hasRole } from "@/lib/claims";
import { chabi, ChabiError } from "@/lib/chabi";

type Props = { searchParams: Promise<Record<string, string | string[] | undefined>> };

/** One or two letters for an author's avatar, from a name or an email address. */
function initials(author: string): string {
  const words = author.split("@")[0].split(/[\s._-]+/).filter(Boolean);
  const letters = words.length > 1 ? words[0][0] + words[words.length - 1][0] : (words[0] ?? "?")[0];
  return letters.toUpperCase();
}

export default async function Dashboard({ searchParams }: Props) {
  const params = await searchParams;
  const { session, claims } = await requireViewer("/dashboard");

  // Chabi and the API are called in parallel, both from this server.
  const [profile, notes] = await Promise.all([
    chabi.me(session.accessToken).catch((e: unknown) => (e instanceof ChabiError ? e : Promise.reject(e))),
    api<{ notes: Note[] }>("GET", "/api/notes", session.accessToken),
  ]);
  if ((profile instanceof ChabiError && profile.status === 401) || (!notes.ok && notes.status === 401)) sessionEnded();
  const roles = claims.roles ?? [];
  const permissions = claims.permissions ?? [];
  const canWrite = can(claims, "notes:write");
  const name = profile instanceof ChabiError || !profile.name ? "" : profile.name;

  return (
    <div className="page">
      <Notice params={params} />
      <header className="greeting">
        <span className="avatar avatar-large" aria-hidden="true">{initials(name || claims.email || "?")}</span>
        <div className="page-head">
          <h1>Hello{name ? `, ${name}` : ""}</h1>
          <p>Your notes, and what your account is allowed to do with them.</p>
        </div>
      </header>

      <div className="dash">
        <section className="panel" aria-labelledby="notes-heading">
          <div className="panel-head">
            <h2 id="notes-heading">Notes</h2>
            {notes.ok && (
              <span className="count">{notes.data.notes.length} {notes.data.notes.length === 1 ? "note" : "notes"}</span>
            )}
          </div>
          {!notes.ok && notes.status === 403 ? (
            <div className="callout">
              <span className="callout-icon"><Icon name="lock" /></span>
              <div className="callout-body">
                <h3>No role yet</h3>
                <p>
                  Your account is signed in but has no <code>notes:read</code> permission, so the notes API refused the
                  request with <code>403</code>. Authentication says who you are; authorization says what you may do.
                </p>
                <p>Grant a role from the repository root:</p>
                <pre className="code">./examples/fullstack/grant-role.sh {claims.email ?? "you@example.com"} writer</pre>
                <p className="small">
                  Roles are copied into the access token when it is issued, so a new role appears when the token is next
                  refreshed (within a minute in this example) or when you sign in again.
                </p>
              </div>
            </div>
          ) : !notes.ok ? (
            <p className="alert alert-error">
              <Icon name="alert" />
              <span>The notes API answered {notes.status} ({notes.code}).</span>
            </p>
          ) : (
            <>
              {canWrite ? (
                <form action="/notes/create" method="post" className="composer">
                  <label className="sr-only" htmlFor="note-text">New note</label>
                  <textarea id="note-text" name="text" required maxLength={500} rows={2} placeholder="Write a note…" />
                  <div className="composer-foot">
                    <span className="small muted">Up to 500 characters. Everyone with a role can read it.</span>
                    <button type="submit" className="button button-small">Add</button>
                  </div>
                </form>
              ) : (
                <p className="note-hint">You can read notes. Writing needs <code>notes:write</code> (the writer or editor role).</p>
              )}
              {notes.data.notes.length === 0 ? (
                <div className="empty">
                  <strong>No notes yet</strong>
                  {canWrite ? "Add the first one above." : "Notes appear here when a writer or editor adds one."}
                </div>
              ) : (
                <ul className="notes">
                  {notes.data.notes.map((n) => (
                    <li key={n.id} className="note">
                      <span className={n.author_id === "system" ? "avatar avatar-system" : "avatar"} aria-hidden="true">
                        {initials(n.author)}
                      </span>
                      <div>
                        <div className="note-meta">
                          <span className="note-author">{n.author}</span>
                          <time dateTime={n.created_at}>{new Date(n.created_at).toLocaleString("en-GB", { timeZone: "UTC" })} UTC</time>
                        </div>
                        {/* React escapes text, so a note containing <script> is shown, not run. */}
                        <p className="note-text">{n.text}</p>
                      </div>
                      {canWrite && (n.author_id === claims.sub || hasRole(claims, "editor")) && (
                        <form action="/notes/delete" method="post">
                          <input type="hidden" name="id" value={n.id} />
                          <button type="submit" className="text-button danger">
                            <Icon name="trash" />
                            Delete
                          </button>
                        </form>
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </>
          )}
        </section>

        <aside className="panel access" aria-labelledby="access-heading">
          <h2 id="access-heading">Your access</h2>
          {profile instanceof ChabiError ? (
            <p className="alert alert-error">
              <Icon name="alert" />
              <span>Could not load your profile from Chabi ({profile.code}).</span>
            </p>
          ) : (
            <dl className="facts">
              <div>
                <dt>Email</dt>
                <dd>
                  {profile.email}{" "}
                  {profile.email_verified ? (
                    <span className="pill pill-ok"><Icon name="check" />verified</span>
                  ) : (
                    <span className="pill pill-neutral">unverified</span>
                  )}
                </dd>
              </div>
              <div>
                <dt>Roles</dt>
                <dd>{roles.length ? roles.map((r) => <span key={r} className="pill">{r}</span>) : <span className="muted">none yet</span>}</dd>
              </div>
              <div>
                <dt>Permissions</dt>
                <dd>{permissions.length ? permissions.map((p) => <code key={p} className="pill">{p}</code>) : <span className="muted">none yet</span>}</dd>
              </div>
            </dl>
          )}
          <p className="access-note">
            Read from your access token for display. The notes API verifies the token itself and makes the decision on every
            request.
          </p>
        </aside>
      </div>
    </div>
  );
}
