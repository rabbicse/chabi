import Link from "next/link";
import { redirect } from "next/navigation";
import { BrandMark } from "@/components/Icon";
import { PasskeySignIn } from "@/components/PasskeySignIn";
import { Notice } from "@/components/Notice";
import { getViewer } from "@/lib/auth";
import { config } from "@/lib/config";

type Props = { searchParams: Promise<Record<string, string | string[] | undefined>> };

export default async function SignIn({ searchParams }: Props) {
  const params = await searchParams;
  if (await getViewer()) redirect("/dashboard");
  // The return path is re-validated by the route handler; here it only fills a hidden field.
  const next = typeof params.next === "string" ? params.next : "";
  const providers = config().socialProviders;
  const nextQuery = next ? `?next=${encodeURIComponent(next)}` : "";
  const names: Record<string, string> = { google: "Google", github: "GitHub" };
  return (
    <div className="auth">
      <section className="auth-form">
        <header className="page-head">
          <h1>Sign in</h1>
          <p>Welcome back. Use the email and password you registered with.</p>
        </header>
        <Notice params={params} />
        {/* A plain form post: works without JavaScript and needs no inline script. */}
        <form action="/auth/signin" method="post" className="form">
          <input type="hidden" name="next" value={next} />
          <label className="field">
            <span className="field-label">Email</span>
            <input name="email" type="email" autoComplete={config().passkeySignIn ? "username webauthn" : "username"} required maxLength={254} placeholder="ada@example.com" />
          </label>
          <label className="field">
            <span className="field-label">Password</span>
            <input name="password" type="password" autoComplete="current-password" required maxLength={256} />
          </label>
          <button type="submit" className="button button-block">Sign in</button>
        </form>
        {config().passkeySignIn && <PasskeySignIn next={next} />}
        {providers.length > 0 && (
          <div className="form" aria-label="Other ways to sign in">
            {/* Plain links: the server starts the sign-in and redirects to the provider. */}
            {providers.map((p) => (
              <a key={p} href={`/auth/external/${p}${nextQuery}`} className="button button-block">
                Continue with {names[p]}
              </a>
            ))}
            <p className="field-label">Sign in with a provider is new and has not been independently reviewed.</p>
          </div>
        )}
        {config().opaqueSignIn && (
          <p className="auth-switch">
            {/* A plain link: works without JavaScript until the page itself needs it. */}
            <a href={`/signin/opaque${nextQuery}`}>Sign in without sending your password (experimental)</a>
          </p>
        )}
        <p className="auth-switch">
          New here? <Link href="/signup">Create an account</Link>
        </p>
      </section>

      <aside className="auth-aside" aria-labelledby="signin-aside">
        <BrandMark />
        <h2 id="signin-aside">Behind this form</h2>
        <ol className="steps">
          <li><span>The form posts to a route on <strong>this app&apos;s server</strong>. No JavaScript is involved.</span></li>
          <li><span>The server sends your email and password to <strong>Chabi</strong> with the app&apos;s client secret.</span></li>
          <li><span>Chabi returns tokens. The server seals them into an <strong>httpOnly cookie</strong> that page scripts cannot read.</span></li>
        </ol>
      </aside>
    </div>
  );
}
