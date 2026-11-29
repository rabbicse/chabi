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
};

export function message(code: string | string[] | undefined): string | null {
  return typeof code === "string" && Object.hasOwn(messages, code) ? messages[code] : null;
}
