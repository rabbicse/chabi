import type { Metadata } from "next";
import Link from "next/link";
import { headers } from "next/headers";
import { getViewer } from "@/lib/auth";
import { hasRole } from "@/lib/claims";
import "./globals.css";

export const metadata: Metadata = {
  title: "Keyora Notes",
  description: "A full-stack example: Next.js and Go, signed in with Keyora.",
  referrer: "strict-origin-when-cross-origin",
};

export default async function RootLayout({ children }: { children: React.ReactNode }) {
  // Reading the request makes every page render per request, which the CSP
  // nonce requires; Next.js applies the nonce to its own scripts.
  await headers();
  const viewer = await getViewer();
  return (
    <html lang="en">
      <body>
        <header className="topbar">
          <Link href="/" className="brand">
            <span className="brand-mark" aria-hidden="true">K</span> Keyora Notes
          </Link>
          <nav aria-label="Main">
            {viewer ? (
              <>
                <Link href="/dashboard">Notes</Link>
                {hasRole(viewer.claims, "editor") && <Link href="/reports">Reports</Link>}
                <Link href="/sessions">Sessions</Link>
                <form action="/auth/signout" method="post">
                  <button type="submit" className="link-button">Sign out</button>
                </form>
              </>
            ) : (
              <>
                <Link href="/signin">Sign in</Link>
                <Link href="/signup" className="button button-small">Create account</Link>
              </>
            )}
          </nav>
        </header>
        <main>{children}</main>
        <footer className="footer">
          Example application for <a href="https://github.com/rabbicse/keyora">Keyora</a>. Tokens never reach this page&apos;s JavaScript.
        </footer>
      </body>
    </html>
  );
}
