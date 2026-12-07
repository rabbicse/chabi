import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { BrandMark } from "@/components/Icon";
import { Notice } from "@/components/Notice";
import { OpaqueSignUp } from "@/components/OpaqueSignUp";
import { getViewer } from "@/lib/auth";
import { config } from "@/lib/config";

type Props = { searchParams: Promise<Record<string, string | string[] | undefined>> };

export default async function SignUpOpaque({ searchParams }: Props) {
  if (!config().opaqueSignIn) notFound();
  const params = await searchParams;
  if (await getViewer()) redirect("/dashboard");
  return (
    <div className="auth">
      <section className="auth-form">
        <header className="page-head">
          <h1>Create an account</h1>
          <p>Your password stays on this device. This way of signing up is experimental and has not been independently reviewed.</p>
        </header>
        <Notice params={params} />
        <OpaqueSignUp />
        <p className="auth-switch">
          <Link href="/signup">Use the password form instead</Link>
        </p>
      </section>

      <aside className="auth-aside" aria-labelledby="signup-aside">
        <BrandMark />
        <h2 id="signup-aside">What happens next</h2>
        <ol className="steps">
          <li><span>Your browser turns the password into an <strong>OPAQUE record</strong> and sends only that.</span></li>
          <li><span>This app checks only the <strong>length</strong> and that it is not your email, because Chabi never sees the password.</span></li>
          <li><span>A new account has <strong>no roles</strong>. The notes API refuses it until an administrator grants one.</span></li>
        </ol>
      </aside>
    </div>
  );
}
