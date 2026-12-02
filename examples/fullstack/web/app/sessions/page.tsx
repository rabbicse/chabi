import { Icon } from "@/components/Icon";
import { Notice } from "@/components/Notice";
import { requireViewer, sessionEnded } from "@/lib/auth";
import { chabi, ChabiError } from "@/lib/chabi";

type Props = { searchParams: Promise<Record<string, string | string[] | undefined>> };

const fmt = (iso: string) => new Date(iso).toLocaleString("en-GB", { timeZone: "UTC" }) + " UTC";

/** A short label such as "Chrome on macOS" for a user agent, or null when it is not a browser we recognise. */
function describe(ua: string): { label: string; mobile: boolean } | null {
  const browser = /Edg\//.test(ua) ? "Edge" : /Firefox\//.test(ua) ? "Firefox" : /Chrome\//.test(ua) ? "Chrome"
    : /Safari\//.test(ua) ? "Safari" : null;
  const os = /iPhone|iPad/.test(ua) ? "iOS" : /Android/.test(ua) ? "Android" : /Mac OS X/.test(ua) ? "macOS"
    : /Windows/.test(ua) ? "Windows" : /Linux/.test(ua) ? "Linux" : null;
  if (!browser) return null;
  return { label: os ? `${browser} on ${os}` : browser, mobile: /Mobile|iPhone|Android/.test(ua) };
}

export default async function Sessions({ searchParams }: Props) {
  const params = await searchParams;
  const { session } = await requireViewer("/sessions");
  const list = await chabi.sessions(session.accessToken).catch((e: unknown) => (e instanceof ChabiError && e.status === 401 ? "ended" : null));
  if (list === "ended") sessionEnded();
  return (
    <div className="page">
      <Notice params={params} />
      <header className="page-head">
        <h1>Where you are signed in</h1>
        <p>
          Each sign-in is a Chabi session with its own refresh token. Signing one out revokes it at once: its refresh token
          stops working, and its current access token expires within minutes.
        </p>
      </header>
      <section className="panel" aria-label="Sessions">
        {list === null ? (
          <p className="alert alert-error">
            <Icon name="alert" />
            <span>Could not load sessions from Chabi.</span>
          </p>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr><th>Device</th><th>IP address</th><th>Signed in</th><th>Last active</th><th><span className="sr-only">Action</span></th></tr>
              </thead>
              <tbody>
                {list.map((s) => {
                  const device = describe(s.user_agent);
                  return (
                    <tr key={s.id}>
                      <td className="cell-main">
                        <div className="device">
                          <Icon name={device?.mobile ? "phone" : "devices"} />
                          <div>
                            <span className="device-name">
                              {device?.label ?? (s.user_agent || "unknown")}
                              {s.id === session.sessionId && <span className="pill pill-ok">this browser</span>}
                            </span>
                            {device && <span className="device-agent" title={s.user_agent}>{s.user_agent}</span>}
                          </div>
                        </div>
                      </td>
                      <td data-label="IP address">{s.ip}</td>
                      <td data-label="Signed in" className="nowrap">{fmt(s.created_at)}</td>
                      <td data-label="Last active" className="nowrap">{fmt(s.last_used_at)}</td>
                      <td className="actions-cell">
                        <form action="/sessions/revoke" method="post">
                          <input type="hidden" name="id" value={s.id} />
                          <button type="submit" className="text-button danger">
                            <Icon name="signout" />
                            Sign out
                          </button>
                        </form>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
