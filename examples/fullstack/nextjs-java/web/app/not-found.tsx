import Link from "next/link";

export default function NotFound() {
  return (
    <section className="panel stack">
      <h1>Not found</h1>
      <p>There is no page at this address.</p>
      <p><Link href="/">Back to the start page</Link></p>
    </section>
  );
}
