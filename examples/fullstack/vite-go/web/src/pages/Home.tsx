import { useApp } from "../context";
import { Link } from "../router";

export function Home() {
  const { viewer, go } = useApp();
  return (
    <section className="home">
      <div>
        <h1>Chabi notes</h1>
        <p className="lead">
          A small notes app that signs people in with Chabi. This page is React, built with Vite; a Go server
          behind it keeps the tokens, so this page&apos;s JavaScript never sees one.
        </p>
        <div className="actions">
          {viewer ? (
            <Link to="/dashboard" go={go} className="button">Dashboard</Link>
          ) : (
            <>
              <Link to="/signin" go={go} className="button">Sign in</Link>
              <Link to="/signup" go={go} className="button button-secondary">Create account</Link>
            </>
          )}
        </div>
      </div>
    </section>
  );
}
