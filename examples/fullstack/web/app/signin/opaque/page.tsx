import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { BrandMark } from "@/components/Icon";
import { Notice } from "@/components/Notice";
import { OpaqueSignIn } from "@/components/OpaqueSignIn";
import { getViewer } from "@/lib/auth";
import { config } from "@/lib/config";

type Props = { searchParams: Promise<Record<string, string | string[] | undefined>> };

export default async function SignInOpaque({ searchParams }: Props) {
  if (!config().opaqueSignIn) notFound();
  const params = await searchParams;
  if (await getViewer()) redirect("/dashboard");
  // The return path is re-validated by the route handler; here it only goes along.
  const next = typeof params.next === "string" ? params.next : "";
  return (
    <div className="auth">
      <section className="auth-form">
        <header className="page-head">
          <h1>Sign in</h1>
          <p>Your password stays on this device. This way of signing in is experimental and has not been independently reviewed.</p>
        </header>
        <Notice params={params} />
        <OpaqueSignIn next={next} />
        <p className="auth-switch">
          <Link href="/signin">Use the password form instead</Link>
        </p>
      </section>

      <aside className="auth-aside" aria-labelledby="signin-aside">
        <BrandMark />
        <h2 id="signin-aside">Behind this form</h2>
        <ol className="steps">
          <li><span>Your browser runs <strong>Argon2id and OPAQUE</strong> in WebAssembly. The password never leaves it.</span></li>
          <li><span>It sends protocol messages to <strong>this app&apos;s server</strong>, which adds the client secret and passes them to Chabi.</span></li>
          <li><span>Chabi returns tokens to the server, which seals them into an <strong>httpOnly cookie</strong>. The browser sees no token.</span></li>
        </ol>
      </aside>
    </div>
  );
}
