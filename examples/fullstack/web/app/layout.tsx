import type { Metadata } from "next";
import Link from "next/link";
import { headers } from "next/headers";
import { BrandMark } from "@/components/Icon";
import { NavLink } from "@/components/NavLink";
import { getViewer } from "@/lib/auth";
import { hasRole } from "@/lib/claims";
import "./globals.css";

export const metadata: Metadata = {
  title: "Chabi Notes",
  description: "A full-stack example: Next.js and Go, signed in with Chabi.",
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
        <a href="#main" className="skip">Skip to content</a>
        <header className="topbar">
          <div className="topbar-inner">
            <Link href="/" className="brand">
              <BrandMark />
              Chabi Notes
            </Link>
            {viewer ? (
              <>
                <nav aria-label="Main" className="nav">
                  <NavLink href="/dashboard" icon="notes">Notes</NavLink>
                  {hasRole(viewer.claims, "editor") && <NavLink href="/reports" icon="chart">Reports</NavLink>}
                  <NavLink href="/sessions" icon="devices">Sessions</NavLink>
                  <NavLink href="/security" icon="shield">Security</NavLink>
                </nav>
                <div className="account">
                  {viewer.claims.email && <span className="account-email">{viewer.claims.email}</span>}
                  <form action="/auth/signout" method="post">
                    <button type="submit" className="button button-small button-bar">Sign out</button>
                  </form>
                </div>
              </>
            ) : (
              <div className="account">
                <Link href="/signin" className="topbar-link">Sign in</Link>
                <Link href="/signup" className="button button-small">Create account</Link>
              </div>
            )}
          </div>
        </header>
        <main id="main">{children}</main>
        <footer className="footer">
          <div className="footer-inner">
            <span>
              Example application for <a href="https://github.com/rabbicse/chabi">Chabi</a>.
            </span>
            <span>Tokens never reach this page&apos;s JavaScript.</span>
          </div>
        </footer>
      </body>
    </html>
  );
}
