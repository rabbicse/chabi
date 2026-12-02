import Link from "next/link";
import { BrandMark, Icon } from "@/components/Icon";
import { getViewer } from "@/lib/auth";

export default async function Home() {
  const viewer = await getViewer();
  return (
    <>
      <section className="home">
        <div>
          <h1>Sign-in that stays on the server.</h1>
          <p className="lead">
            This Next.js app signs users in with Chabi through its own server. The browser holds one sealed, httpOnly
            cookie, never a token, and the Go notes API checks every request&apos;s roles and permissions.
          </p>
          <div className="actions">
            {viewer ? (
              <Link href="/dashboard" className="button">Open your notes</Link>
            ) : (
              <>
                <Link href="/signup" className="button">Create an account</Link>
                <Link href="/signin" className="button button-secondary">Sign in</Link>
              </>
            )}
          </div>
        </div>

        <figure className="flow">
          <div className="flow-node">
            <Icon name="browser" />
            <div>
              <strong>Browser</strong>
              <span>Pages and plain forms. Holds one sealed cookie that page scripts cannot read.</span>
            </div>
          </div>
          <div className="flow-edge"><span>cookie</span></div>
          <div className="flow-node flow-node-app">
            <Icon name="server" />
            <div>
              <strong>Next.js server (this app)</strong>
              <span>Holds the client secret, opens the cookie and refreshes tokens before they expire.</span>
            </div>
          </div>
          <div className="flow-split">
            <div>
              <div className="flow-edge"><span>client secret</span></div>
              <div className="flow-node">
                <BrandMark className="flow-mark" />
                <div>
                  <strong>Chabi</strong>
                  <span>Accounts, sessions, tokens and roles.</span>
                </div>
              </div>
            </div>
            <div>
              <div className="flow-edge"><span>access token</span></div>
              <div className="flow-node">
                <Icon name="shield" />
                <div>
                  <strong>Go notes API</strong>
                  <span>Verifies each token with Chabi&apos;s public keys and checks permissions.</span>
                </div>
              </div>
            </div>
          </div>
          <figcaption>Where each secret lives. The browser talks only to the Next.js server.</figcaption>
        </figure>
      </section>

      <ul className="points">
        <li>
          <Icon name="server" />
          <div><strong>Backend for frontend</strong>The client secret and the tokens live on the Next.js server.</div>
        </li>
        <li>
          <Icon name="refresh" />
          <div><strong>Transparent refresh</strong>Access tokens are renewed before they expire, once even under concurrent requests.</div>
        </li>
        <li>
          <Icon name="shield" />
          <div>
            <strong>Server-side authorization</strong>The Go API verifies tokens locally and enforces <code>notes:read</code>,{" "}
            <code>notes:write</code> and the <code>editor</code> role.
          </div>
        </li>
        <li>
          <Icon name="lock" />
          <div><strong>Defence in depth</strong>Nonce-based CSP, Origin-checked forms, SameSite cookies, no open redirects.</div>
        </li>
      </ul>
    </>
  );
}
