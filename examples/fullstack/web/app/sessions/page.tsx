import { Notice } from "@/components/Notice";
import { requireViewer, sessionEnded } from "@/lib/auth";
import { keyora, KeyoraError } from "@/lib/keyora";

type Props = { searchParams: Promise<Record<string, string | string[] | undefined>> };

const fmt = (iso: string) => new Date(iso).toLocaleString("en-GB", { timeZone: "UTC" }) + " UTC";

export default async function Sessions({ searchParams }: Props) {
  const params = await searchParams;
  const { session } = await requireViewer("/sessions");
  const list = await keyora.sessions(session.accessToken).catch((e: unknown) => (e instanceof KeyoraError && e.status === 401 ? "ended" : null));
  if (list === "ended") sessionEnded();
  return (
    <section className="card">
      <h1>Where you are signed in</h1>
      <Notice params={params} />
      <p className="muted">
        Each sign-in is a Keyora session with its own refresh token. Signing one out revokes it at once: its refresh token
        stops working, and its current access token expires within minutes.
      </p>
      {list === null ? (
        <p className="alert alert-error">Could not load sessions from Keyora.</p>
      ) : (
        <table className="table">
          <thead>
            <tr><th>Device</th><th>IP address</th><th>Signed in</th><th>Last active</th><th /></tr>
          </thead>
          <tbody>
            {list.map((s) => (
              <tr key={s.id}>
                <td data-label="Device">
                  {s.user_agent || "unknown"} {s.id === session.sessionId && <span className="pill pill-ok">this browser</span>}
                </td>
                <td data-label="IP address">{s.ip}</td>
                <td data-label="Signed in">{fmt(s.created_at)}</td>
                <td data-label="Last active">{fmt(s.last_used_at)}</td>
                <td>
                  <form action="/sessions/revoke" method="post">
                    <input type="hidden" name="id" value={s.id} />
                    <button type="submit" className="link-button danger">Sign out</button>
                  </form>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
