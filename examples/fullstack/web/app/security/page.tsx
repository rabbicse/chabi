import { Icon } from "@/components/Icon";
import { KeyAdd } from "@/components/KeyAdd";
import { PasskeyAdd } from "@/components/PasskeyAdd";
import { Notice } from "@/components/Notice";
import { TotpSetup } from "@/components/TotpSetup";
import { requireViewer, sessionEnded } from "@/lib/auth";
import { chabi, ChabiError, type Passkey, type SecurityKey } from "@/lib/chabi";
import { config } from "@/lib/config";

type Props = { searchParams: Promise<Record<string, string | string[] | undefined>> };

const fmt = (iso: string) => new Date(iso).toLocaleString("en-GB", { timeZone: "UTC" }) + " UTC";

export default async function Security({ searchParams }: Props) {
  const params = await searchParams;
  const { session } = await requireViewer("/security");
  let status;
  let keys: SecurityKey[] | null = null; // null: Chabi does not offer security keys
  let passkeys: Passkey[] | null = null; // null: passkeys are off here or at Chabi
  try {
    status = await chabi.mfaStatus(session.accessToken);
    if (status.enabled) keys = await chabi.keys(session.accessToken).catch((e: unknown) => {
      if (e instanceof ChabiError && e.status === 404) return null;
      throw e;
    });
    if (config().passkeySignIn) passkeys = await chabi.passkeys(session.accessToken).catch((e: unknown) => {
      if (e instanceof ChabiError && e.status === 404) return null;
      throw e;
    });
  } catch (e) {
    if (e instanceof ChabiError && e.status === 401) sessionEnded();
    return (
      <div className="page">
        <p className="alert alert-error">
          <Icon name="alert" />
          <span>Could not load your security settings from Chabi.</span>
        </p>
      </div>
    );
  }
  return (
    <div className="page">
      <Notice params={params} />
      <header className="page-head">
        <h1>Two-step sign-in</h1>
        <p>
          After the password, Chabi asks for a second step. Security keys are a second factor here, not a way to sign in
          without a password. They are new in Chabi and have not been independently reviewed.
          {passkeys !== null && " Passkeys, listed separately below, are for signing in without a password."}
        </p>
      </header>

      <section className="panel" aria-label="Authenticator app">
        <div className="panel-head">
          <h2>Authenticator app</h2>
          {status.enabled && <span className="pill pill-ok">on</span>}
        </div>
        {status.enabled ? (
          <p className="muted">
            Two-step sign-in is on. {status.recovery_codes_left} recovery {status.recovery_codes_left === 1 ? "code is" : "codes are"} left.
          </p>
        ) : (
          <TotpSetup />
        )}
      </section>

      {status.enabled && keys !== null && (
        <section className="panel" aria-label="Security keys">
          <div className="panel-head">
            <h2>Security keys</h2>
            <span className="count">{keys.length}</span>
          </div>
          {keys.length === 0 ? (
            <p className="muted">No security keys yet.</p>
          ) : (
            <ul className="keys">
              {keys.map((k) => (
                <li key={k.id} className="key">
                  <div>
                    <span className="device-name">{k.name}</span>
                    <span className="muted small">
                      Added {fmt(k.created_at)}{k.last_used_at ? `, last used ${fmt(k.last_used_at)}` : ", not used yet"}
                    </span>
                  </div>
                  <form action="/security/webauthn/remove" method="post" className="key-remove">
                    <input type="hidden" name="id" value={k.id} />
                    <label className="field">
                      <span className="sr-only">Password to remove {k.name}</span>
                      <input name="password" type="password" autoComplete="current-password" required maxLength={256} placeholder="Password" />
                    </label>
                    <button type="submit" className="text-button danger">
                      <Icon name="trash" />
                      Remove
                    </button>
                  </form>
                </li>
              ))}
            </ul>
          )}
          <h3 className="subhead">Add a key</h3>
          <KeyAdd />
        </section>
      )}

      {passkeys !== null && (
        <section className="panel" aria-label="Passkeys">
          <div className="panel-head">
            <h2>Passkeys</h2>
            <span className="count">{passkeys.length}</span>
          </div>
          <p className="muted">
            A passkey signs you in on its own, with no email, password or code. Passkeys are new in Chabi and have not
            been independently reviewed. They are a different list from security keys, which are only a second step.
          </p>
          {passkeys.length === 0 ? (
            <p className="muted">No passkeys yet.</p>
          ) : (
            <ul className="keys">
              {passkeys.map((k) => (
                <li key={k.id} className="key">
                  <div>
                    <span className="device-name">{k.name}</span>
                    <span className="muted small">
                      Added {fmt(k.created_at)}{k.last_used_at ? `, last used ${fmt(k.last_used_at)}` : ", not used yet"}
                    </span>
                  </div>
                  <form action="/security/passkeys/remove" method="post" className="key-remove">
                    <input type="hidden" name="id" value={k.id} />
                    <label className="field">
                      <span className="sr-only">Password to remove {k.name}</span>
                      <input name="password" type="password" autoComplete="current-password" required maxLength={256} placeholder="Password" />
                    </label>
                    <button type="submit" className="text-button danger">
                      <Icon name="trash" />
                      Remove
                    </button>
                  </form>
                </li>
              ))}
            </ul>
          )}
          <h3 className="subhead">Add a passkey</h3>
          <PasskeyAdd needsCode={status.enabled} />
        </section>
      )}
    </div>
  );
}
