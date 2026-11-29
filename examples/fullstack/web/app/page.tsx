import Link from "next/link";
import { getViewer } from "@/lib/auth";

export default async function Home() {
  const viewer = await getViewer();
  return (
    <section className="hero">
      <h1>Sign-in that stays on the server.</h1>
      <p className="lead">
        This Next.js app signs users in with Keyora through its own server. The browser holds one sealed,
        httpOnly cookie, never a token, and the Go notes API checks every request&apos;s roles and permissions.
      </p>
      <div className="actions">
        {viewer ? (
          <Link href="/dashboard" className="button">Open your notes</Link>
        ) : (
          <>
            <Link href="/signup" className="button">Create an account</Link>
            <Link href="/signin" className="button button-ghost">Sign in</Link>
          </>
        )}
      </div>
      <ul className="features">
        <li><strong>Backend for frontend.</strong> The client secret and the tokens live on the Next.js server.</li>
        <li><strong>Transparent refresh.</strong> Access tokens are renewed before they expire, once even under concurrent requests.</li>
        <li><strong>Server-side authorization.</strong> The Go API verifies tokens locally and enforces <code>notes:read</code>, <code>notes:write</code> and the <code>editor</code> role.</li>
        <li><strong>Defence in depth.</strong> Nonce-based CSP, Origin-checked forms, SameSite cookies, no open redirects.</li>
      </ul>
    </section>
  );
}
