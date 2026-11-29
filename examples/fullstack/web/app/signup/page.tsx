import Link from "next/link";
import { redirect } from "next/navigation";
import { Notice } from "@/components/Notice";
import { getViewer } from "@/lib/auth";

type Props = { searchParams: Promise<Record<string, string | string[] | undefined>> };

export default async function SignUp({ searchParams }: Props) {
  const params = await searchParams;
  if (await getViewer()) redirect("/dashboard");
  return (
    <section className="card narrow">
      <h1>Create an account</h1>
      <Notice params={params} />
      <form action="/auth/signup" method="post" className="form">
        <label>
          Name <span className="muted">(optional)</span>
          <input name="name" autoComplete="name" maxLength={200} />
        </label>
        <label>
          Email
          <input name="email" type="email" autoComplete="email" required maxLength={254} />
        </label>
        <label>
          Password
          <input name="password" type="password" autoComplete="new-password" required minLength={8} maxLength={256} aria-describedby="pw-help" />
        </label>
        <p id="pw-help" className="muted small">
          At least 8 characters. Keyora refuses passwords found in breach lists, so a long phrase works best.
        </p>
        <button type="submit" className="button">Create account</button>
      </form>
      <p className="muted">
        Already registered? <Link href="/signin">Sign in</Link>.
      </p>
    </section>
  );
}
