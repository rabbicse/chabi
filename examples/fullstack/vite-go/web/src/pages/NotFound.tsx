import { useApp } from "../context";
import { Link } from "../router";

export function NotFound() {
  const { go } = useApp();
  return (
    <section className="panel stack">
      <h1>Not found</h1>
      <p>There is no page at this address.</p>
      <p><Link to="/" go={go}>Back to the start page</Link></p>
    </section>
  );
}
