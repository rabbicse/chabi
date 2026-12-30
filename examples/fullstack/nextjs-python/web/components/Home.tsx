"use client";

import { useApp } from "@/lib/context";
import Link from "next/link";

export function Home() {
  const { viewer } = useApp();
  return (
    <section className="home">
      <div>
        <h1>Chabi notes</h1>
        <p className="lead">
          A small notes app that signs people in with Chabi. This page is Next.js; a backend server behind it
          keeps the tokens, so this page&apos;s JavaScript never sees one.
        </p>
        <div className="actions">
          {viewer ? (
            <Link href="/dashboard" className="button">Dashboard</Link>
          ) : (
            <>
              <Link href="/signin" className="button">Sign in</Link>
              <Link href="/signup" className="button button-secondary">Create account</Link>
            </>
          )}
        </div>
      </div>
    </section>
  );
}
