import Link from "next/link";
import { redirect } from "next/navigation";
import { Notice } from "@/components/Notice";
import { getViewer } from "@/lib/auth";

type Props = { searchParams: Promise<Record<string, string | string[] | undefined>> };

export default async function SignIn({ searchParams }: Props) {
  const params = await searchParams;
  if (await getViewer()) redirect("/dashboard");
  // The return path is re-validated by the route handler; here it only fills a hidden field.
  const next = typeof params.next === "string" ? params.next : "";
  return (
    <section className="card narrow">
      <h1>Sign in</h1>
      <Notice params={params} />
      {/* A plain form post: works without JavaScript and needs no inline script. */}
      <form action="/auth/signin" method="post" className="form">
        <input type="hidden" name="next" value={next} />
        <label>
          Email
          <input name="email" type="email" autoComplete="username" required maxLength={254} />
        </label>
        <label>
          Password
          <input name="password" type="password" autoComplete="current-password" required maxLength={256} />
        </label>
        <button type="submit" className="button">Sign in</button>
      </form>
      <p className="muted">
        New here? <Link href="/signup">Create an account</Link>.
      </p>
    </section>
  );
}
