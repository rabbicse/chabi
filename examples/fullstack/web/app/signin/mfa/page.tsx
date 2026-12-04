import { cookies } from "next/headers";
import Link from "next/link";
import { redirect } from "next/navigation";
import { BrandMark } from "@/components/Icon";
import { KeySignIn } from "@/components/KeySignIn";
import { Notice } from "@/components/Notice";
import { getViewer } from "@/lib/auth";
import { mfaCookieName, readMfaCookie } from "@/lib/mfa";

type Props = { searchParams: Promise<Record<string, string | string[] | undefined>> };

export default async function SignInSecondStep({ searchParams }: Props) {
  const params = await searchParams;
  if (await getViewer()) redirect("/dashboard");
  // Without the sealed cookie from the password step there is nothing to finish.
  const step = readMfaCookie((await cookies()).get(mfaCookieName())?.value);
  if (!step) redirect("/signin");
  return (
    <div className="auth">
      <section className="auth-form">
        <header className="page-head">
          <h1>Second step</h1>
          <p>Your password was right. Now use a code from your authenticator app, a recovery code
            {step.webauthn ? ", or a security key" : ""}.</p>
        </header>
        <Notice params={params} />
        <form action="/auth/mfa/code" method="post" className="form">
          <div className="field">
            <label htmlFor="code" className="field-label">Code</label>
            <input id="code" name="code" autoComplete="one-time-code" required maxLength={64} autoFocus />
            <span className="field-help">Six digits from the app, or a recovery code (each works once).</span>
          </div>
          <button type="submit" className="button button-block">Continue</button>
        </form>
        {step.webauthn && <KeySignIn />}
        <p className="auth-switch">
          <Link href="/signin">Start again</Link>
        </p>
      </section>

      <aside className="auth-aside" aria-labelledby="mfa-aside">
        <BrandMark />
        <h2 id="mfa-aside">Behind this step</h2>
        <ol className="steps">
          <li><span>Chabi answered the password with a short-lived <strong>second-step token</strong>. It sits in a sealed httpOnly cookie, out of reach of page scripts.</span></li>
          <li><span>A code goes to this app&apos;s server. A security key signs a challenge in the browser, and only its answer is posted back.</span></li>
          <li><span>Security keys here are a <strong>second factor</strong> after the password, not a way to sign in without one. They are new in Chabi and not independently reviewed.</span></li>
        </ol>
      </aside>
    </div>
  );
}
