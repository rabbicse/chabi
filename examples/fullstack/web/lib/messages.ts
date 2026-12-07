// Every message a page can show, by code. Pages look codes up here instead of
// echoing text from the URL, so a crafted link cannot put words on the page.
export const messages: Record<string, string> = {
  invalid_credentials: "That email and password do not match.",
  account_locked: "Too many failed attempts. The account is locked for a while; try again later.",
  account_disabled: "This account is disabled.",
  email_not_verified: "Confirm your email address first. We sent you a link.",
  email_taken: "An account with this email already exists. Sign in instead.",
  weak_password:
    "Choose a different password: at least 8 characters, not your email, and not one that appears in lists of breached passwords.",
  // The OPAQUE sign-up form checks length and the email only: Chabi never sees the password there.
  opaque_weak_password: "Choose a different password: at least 8 characters, and not your email address.",
  invalid_email: "Enter a valid email address.",
  invalid_name: "Names can be up to 200 characters, without control characters.",
  rate_limited: "Too many attempts from your network. Wait a minute and try again.",
  unavailable: "The sign-in service is unreachable. Try again shortly.",
  unexpected: "Something went wrong. Try again.",
  check_email: "Check your inbox to confirm your email address, then sign in.",
  signed_out: "You are signed out.",
  session_expired: "Your session ended. Sign in again.",
  note_added: "Note added.",
  note_deleted: "Note deleted.",
  note_invalid: "A note needs 1 to 500 characters.",
  forbidden: "Your roles do not allow that. The notes API refused it.",
  session_revoked: "Session signed out.",
  invalid_mfa_code: "That code is not right, or it was already used. Try the next code from your app, or a recovery code.",
  invalid_webauthn_credential: "The security key was not accepted. Try again, or use a code.",
  mfa_expired: "The second step took too long. Sign in again.",
  mfa_unavailable: "This server has no key for two-step sign-in, so it cannot be turned on here.",
  mfa_busy: "Your two-step settings changed at the same moment. Try again.",
  webauthn_not_available: "You have no security key for this app. Use a code.",
  webauthn_not_configured: "This app is not set up for security keys.",
  webauthn_credential_exists: "That security key is already registered. Use another one.",
  too_many_webauthn_credentials: "You have 10 security keys, the most allowed. Remove one first.",
  invalid_webauthn_registration: "The security key could not be added. Start again.",
  key_unsupported: "This browser cannot use security keys.",
  key_cancelled: "No security key was used. Try again.",
  invalid_external_state: "That sign-in could not be completed: it expired, was already used or did not start in this browser. Try again.",
  external_sign_in_failed: "The sign-in with that provider failed. Try again, or use your email and password.",
  external_account_not_linked: "That account is not linked to a user here. Sign in with your email and password, or ask for an account.",
  external_email_unverified: "That provider has not verified the email address of the account. Verify it there, or use another way to sign in.",
  provider_not_configured: "That provider is not set up for this app.",
  social_login_unavailable: "Signing in with a provider is not available on this server.",
  social_refused: "That sign-in did not start in this browser, so this app refused it. Start again from the sign-in page.",
  social_cancelled: "Sign-in with the provider was cancelled.",
  opaque_unavailable: "Signing in without sending your password is not available on this server. Use the password form.",
  mfa_enabled: "Two-step sign-in is on.",
  key_removed: "Security key removed.",
};

export function message(code: string | string[] | undefined): string | null {
  return typeof code === "string" && Object.hasOwn(messages, code) ? messages[code] : null;
}
