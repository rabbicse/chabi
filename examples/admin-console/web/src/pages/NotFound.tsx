import { useApp } from "../context";
import { Link } from "../router";

export function NotFound() {
  const app = useApp();
  return (
    <section className="panel">
      <h1>Page not found</h1>
      <p className="muted note-top">
        There is no page at this address. Go to <Link to="/users" go={app.go}>Users</Link>.
      </p>
    </section>
  );
}
