/**
 * The operations on invitations that are an administrator's, for ConfidentialClient. Like
 * groups.ts, only server.ts imports this file, so that nothing here is in a bundle for a
 * browser. The two calls of the invited person are in api.ts. Not exported from any entry.
 *
 * New, not independently reviewed, not published yet.
 */
import { input, invalid, need, objectOf, optionalText, putFields, putFlag, putText, text, texts } from "./api.js";
import { readFields } from "./fields.js";
import type { Invitation, InvitationInput, InvitationSending, SentInvitation } from "./types.js";

function putTexts(body: Record<string, unknown>, member: string, value: unknown, name: string): void {
  if (value === undefined) return;
  const list: unknown[] | undefined = Array.isArray(value) ? [...value] : undefined;
  if (list === undefined || list.some((one) => typeof one !== "string")) throw new TypeError(`${name} must be a list of strings`);
  body[member] = list;
}

/** The members of a resend, which a create has too. The range of the lifetime is for Chabi to check. */
export function sending(given: InvitationSending = {}): Record<string, unknown> {
  const from = input(given);
  const body: Record<string, unknown> = {};
  const seconds = from["expiresInSeconds"];
  if (seconds !== undefined) {
    if (!Number.isSafeInteger(seconds)) throw new TypeError("expiresInSeconds must be a whole number");
    body["expires_in_seconds"] = seconds;
  }
  putFlag(body, "send_email", from["sendEmail"], "sendEmail");
  return body;
}

export function newInvitation(given: InvitationInput): Record<string, unknown> {
  const from = input(given);
  const body: Record<string, unknown> = { email: need(from["email"], "email") };
  putText(body, "name", from["name"], "name");
  putTexts(body, "role_ids", from["roleIds"], "roleIds");
  putTexts(body, "group_ids", from["groupIds"], "groupIds");
  putFields(body, from["fields"]);
  return { ...body, ...sending(given) };
}

/** Chabi always sends both lists. Without one, an administrator would take "not known" for "none". */
function idsIn(raw: Record<string, unknown>, name: string): string[] {
  if (raw[name] === undefined || raw[name] === null) throw invalid(name);
  return texts(raw, name);
}

export function toInvitation(answer: unknown): Invitation {
  const raw = objectOf(answer, "the invitation");
  const fields = readFields(raw["fields"]);
  if (fields === undefined) throw invalid("fields");
  if (typeof raw["mailed"] !== "boolean") throw invalid("mailed");
  const invitation: Invitation = {
    id: text(raw, "id"),
    tenantId: text(raw, "tenant_id"),
    email: text(raw, "email"),
    name: optionalText(raw, "name") ?? "",
    status: text(raw, "status"),
    roleIds: idsIn(raw, "role_ids"),
    groupIds: idsIn(raw, "group_ids"),
    fields,
    invitedByType: text(raw, "invited_by_type"),
    invitedBy: optionalText(raw, "invited_by") ?? "",
    mailed: raw["mailed"],
    expiresAt: text(raw, "expires_at"),
    createdAt: text(raw, "created_at"),
    updatedAt: text(raw, "updated_at"),
    raw,
  };
  const userId = optionalText(raw, "user_id");
  if (userId !== undefined) invitation.userId = userId;
  const closedAt = optionalText(raw, "closed_at");
  if (closedAt !== undefined) invitation.closedAt = closedAt;
  return invitation;
}

/** The token, and `raw`, which has it too, are not enumerable: whatever prints the result does not print them. */
export function toSentInvitation(answer: unknown): SentInvitation {
  const raw = objectOf(answer, "the answer");
  const sent = { invitation: toInvitation(raw["invitation"]) };
  const token = optionalText(raw, "token");
  if (token !== undefined) Object.defineProperty(sent, "token", { value: token, enumerable: false });
  return Object.defineProperty(sent, "raw", { value: raw, enumerable: false }) as SentInvitation;
}
