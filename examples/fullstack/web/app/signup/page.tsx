import Link from "next/link";
import { redirect } from "next/navigation";
import { BrandMark } from "@/components/Icon";
import { Notice } from "@/components/Notice";
import { getViewer } from "@/lib/auth";
import { config } from "@/lib/config";

type Props = { searchParams: Promise<Record<string, string | string[] | undefined>> };

export default async function SignUp({ searchParams }: Props) {
  const params = await searchParams;
  if (await getViewer()) redirect("/dashboard");
  return (
    <div className="auth">
      <section className="auth-form">
        <header className="page-head">
          <h1>Create an account</h1>
          <p>Sign up with your email address and a password.</p>
        </header>
        <Notice params={params} />
        <form action="/auth/signup" method="post" className="form">
          <label className="field">
            <span className="field-label">Name <span className="optional">(optional)</span></span>
            <input name="name" autoComplete="name" maxLength={200} placeholder="Ada Lovelace" />
          </label>
          <label className="field">
            <span className="field-label">Email</span>
            <input name="email" type="email" autoComplete="email" required maxLength={254} placeholder="ada@example.com" />
          </label>
          <label className="field">
            <span className="field-label">Password</span>
            <input name="password" type="password" autoComplete="new-password" required minLength={8} maxLength={256} aria-describedby="pw-help" />
          </label>
          <p id="pw-help" className="field-help">
            At least 8 characters. Chabi refuses passwords found in breach lists, so a long phrase works best.
          </p>
          <button type="submit" className="button button-block">Create account</button>
        </form>
        {config().opaqueSignIn && (
          <p className="auth-switch">
            <a href="/signup/opaque">Create an account without sending your password (experimental)</a>
          </p>
        )}
        <p className="auth-switch">
          Already registered? <Link href="/signin">Sign in</Link>
        </p>
      </section>

      <aside className="auth-aside" aria-labelledby="signup-aside">
        <BrandMark />
        <h2 id="signup-aside">What happens next</h2>
        <ol className="steps">
          <li><span><strong>Chabi checks the password</strong> and refuses common ones and those found in breach lists.</span></li>
          <li><span>A new account has <strong>no roles</strong>. The notes API refuses it until an administrator grants one.</span></li>
          <li><span>Every sign-in is a <strong>session</strong> you can see and end on the Sessions page.</span></li>
        </ol>
      </aside>
    </div>
  );
}
