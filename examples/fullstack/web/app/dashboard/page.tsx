import { Notice } from "@/components/Notice";
import { api, type Note } from "@/lib/api";
import { requireViewer, sessionEnded } from "@/lib/auth";
import { can, hasRole } from "@/lib/claims";
import { keyora, KeyoraError } from "@/lib/keyora";

type Props = { searchParams: Promise<Record<string, string | string[] | undefined>> };

export default async function Dashboard({ searchParams }: Props) {
  const params = await searchParams;
  const { session, claims } = await requireViewer("/dashboard");

  // Keyora and the API are called in parallel, both from this server.
  const [profile, notes] = await Promise.all([
    keyora.me(session.accessToken).catch((e: unknown) => (e instanceof KeyoraError ? e : Promise.reject(e))),
    api<{ notes: Note[] }>("GET", "/api/notes", session.accessToken),
  ]);
  if ((profile instanceof KeyoraError && profile.status === 401) || (!notes.ok && notes.status === 401)) sessionEnded();
  const roles = claims.roles ?? [];
  const permissions = claims.permissions ?? [];
  const canWrite = can(claims, "notes:write");

  return (
    <div className="stack">
      <Notice params={params} />
      <section className="card">
        <h1>Hello{profile instanceof KeyoraError || !profile.name ? "" : `, ${profile.name}`}</h1>
        {profile instanceof KeyoraError ? (
          <p className="alert alert-error">Could not load your profile from Keyora ({profile.code}).</p>
        ) : (
          <dl className="facts">
            <dt>Email</dt>
            <dd>
              {profile.email} {profile.email_verified ? <span className="pill pill-ok">verified</span> : <span className="pill">unverified</span>}
            </dd>
            <dt>Roles</dt>
            <dd>{roles.length ? roles.map((r) => <span key={r} className="pill">{r}</span>) : <span className="muted">none yet</span>}</dd>
            <dt>Permissions</dt>
            <dd>{permissions.length ? permissions.map((p) => <code key={p} className="pill">{p}</code>) : <span className="muted">none yet</span>}</dd>
          </dl>
        )}
      </section>

      <section className="card">
        <h2>Notes</h2>
        {!notes.ok && notes.status === 403 ? (
          <div className="empty">
            <p>
              Your account is signed in but has no <code>notes:read</code> permission, so the notes API refused the request
              with <code>403</code>. Authentication says who you are; authorization says what you may do.
            </p>
            <p className="muted">Grant a role from the repository root:</p>
            <pre className="code">./examples/fullstack/grant-role.sh {claims.email ?? "you@example.com"} writer</pre>
            <p className="muted small">
              Roles are copied into the access token when it is issued, so a new role appears when the token is next refreshed
              (within a minute in this example) or when you sign in again.
            </p>
          </div>
        ) : !notes.ok ? (
          <p className="alert alert-error">The notes API answered {notes.status} ({notes.code}).</p>
        ) : (
          <>
            {canWrite ? (
              <form action="/notes/create" method="post" className="inline-form">
                <label className="sr-only" htmlFor="note-text">New note</label>
                <input id="note-text" name="text" required maxLength={500} placeholder="Write a note…" />
                <button type="submit" className="button">Add</button>
              </form>
            ) : (
              <p className="muted small">You can read notes. Writing needs <code>notes:write</code> (the writer or editor role).</p>
            )}
            <ul className="notes">
              {notes.data.notes.map((n) => (
                <li key={n.id}>
                  {/* React escapes text, so a note containing <script> is shown, not run. */}
                  <p>{n.text}</p>
                  <div className="note-meta">
                    <span>{n.author}</span>
                    <time dateTime={n.created_at}>{new Date(n.created_at).toLocaleString("en-GB", { timeZone: "UTC" })} UTC</time>
                    {canWrite && (n.author_id === claims.sub || hasRole(claims, "editor")) && (
                      <form action="/notes/delete" method="post">
                        <input type="hidden" name="id" value={n.id} />
                        <button type="submit" className="link-button danger">Delete</button>
                      </form>
                    )}
                  </div>
                </li>
              ))}
            </ul>
          </>
        )}
      </section>
    </div>
  );
}
