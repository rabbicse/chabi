/**
 * What a request sent that no error may show, and how a text that repeats it is found.
 *
 * What answers may not be Chabi: a proxy, or a server for debugging, can repeat a header or a
 * body in an answer of Chabi's shape. An error with that text would put a token into a log
 * line, or into the answer to a browser. The rule is the same in the Go and the Python SDK.
 * Not exported from any entry.
 *
 * New, not independently reviewed, not published yet.
 */

/**
 * The members of a request that an error may show. The value of every other one counts as a
 * secret, also of one that this SDK does not know.
 */
const PUBLIC: ReadonlySet<string> = new Set([
  "client_id", "email", "name", "redirect_uri", "scope", "grant_type", "response_type", "code_challenge", "code_challenge_method",
  "description", "limit", "offset", "expires_in_seconds", "status",
]);

/** The names Chabi reads a client secret by (the second on the single sign-on routes), and each in camelCase. */
const SECRET_NAMES: readonly string[] = ["CLIENT_SECRET", "SIGN_IN_CLIENT_SECRET", "CLIENTSECRET", "SIGNINCLIENTSECRET"];

/**
 * Whether Chabi would read a client secret from a member of this name. Go matches the members
 * of a JSON object without regard to case, by Unicode folding (so U+017F, the long s, is an
 * s); toUpperCase folds at least as much for these names.
 */
export function isClientSecret(name: string): boolean {
  return SECRET_NAMES.includes(name.toUpperCase());
}

/** From this many bytes on a secret is looked for inside a code or a path too. */
const LONG_BYTES = 16;

export interface Sent {
  /** The `Authorization` header. */
  authorization: string | undefined;
  /** The query of the URL, without the question mark. */
  query: string;
  /** The body, when it is JSON. */
  json: string | undefined;
  form: Record<string, string> | undefined;
}

export interface RequestSecrets {
  /**
   * Whether a text has one of them in it, whole: as it is, or escaped for JSON or for a URL,
   * in any letter case. A part of a secret is not noticed.
   */
  quotedIn(text: string): boolean;
  /**
   * Whether a request ID has one of them in it. One of the body that is under 16 bytes counts only
   * when it is the whole ID: the values of user fields can be as short as "3", which many a good
   * ID has in it. Those of the header and of the query, and a client secret in the body, count as
   * in `quotedIn`.
   */
  inRequestId(id: string): boolean;
  /** Whether the error code of an answer can be one. Codes are printed, so text that is none, such as a request that came back, is not taken for one. */
  allowCode(code: string): boolean;
  /** Whether a path has one of them in it, such as a token that was given in place of an ID. */
  inPath(path: string): boolean;
}

/**
 * The secrets of a request: the credentials of its `Authorization` header, together and the
 * password of Basic alone, and what its body and its query have in members that are not public.
 */
export function secretsOf(sent: Sent): RequestSecrets {
  const some = (secrets: string[]) => secrets.filter((secret) => secret !== "");
  const inBody: Found[] = [
    ...Object.entries(sent.form ?? {}).flatMap(([name, value]): Found[] => (PUBLIC.has(name) ? [] : [[String(value), isClientSecret(name)]])),
    ...(sent.json === undefined ? [] : inJson(sent.json)),
  ];
  const body = some(inBody.map(([secret]) => secret));
  // What hides a request ID by being a part of it, however short.
  const credentials = some(inBody.flatMap(([secret, isCredential]) => (isCredential ? [secret] : [])));
  const outside = some([...inAuthorization(sent.authorization ?? ""), ...inQuery(sent.query), ...credentials]);
  const all = [...outside, ...body];
  // A short one, such as a password, may well be a part of a good code or path, and is
  // compared with the whole of it.
  const isLong = (secret: string) => new TextEncoder().encode(secret).byteLength >= LONG_BYTES;
  const long = all.filter(isLong);
  return {
    quotedIn: (text) => quotes(text, all),
    inRequestId: (id) => quotes(id, [...outside, ...body.filter(isLong)]) || quotes(id, body, true),
    allowCode: (code) => /^[0-9A-Za-z_.-]{1,64}$/.test(code) && !all.includes(code) && !quotes(code, long),
    inPath: (path) => quotes(path, long) || path.split("/").some((segment) => all.includes(decoded(segment))),
  };
}

/** Percent-decoded. What is no escape stays as it is, and what is not UTF-8 becomes U+FFFD. */
function decoded(text: string): string {
  return text.replace(/(?:%[0-9A-Fa-f]{2})+/g, (escapes) =>
    new TextDecoder("utf-8", { ignoreBOM: true }).decode(Uint8Array.from(escapes.slice(1).split("%"), (code) => parseInt(code, 16))),
  );
}

function inAuthorization(header: string): string[] {
  const blank = header.indexOf(" ");
  if (blank < 0) return [header];
  const credentials = header.slice(blank).trim();
  if (header.slice(0, blank).toLowerCase() !== "basic") return [credentials];
  try {
    const pair = new TextDecoder().decode(Uint8Array.from(atob(credentials), (c) => c.charCodeAt(0)));
    return [credentials, pair.includes(":") ? pair.slice(pair.indexOf(":") + 1) : ""];
  } catch {
    return [credentials];
  }
}

/**
 * The query is the application's own text: what comes after a semicolon counts as a pair too,
 * and a name without a value is taken for a value.
 */
function inQuery(query: string): string[] {
  const pairs = query.split("&").flatMap((pair) => [pair, ...pair.split(";")]);
  return pairs.flatMap((pair) => {
    const at = pair.indexOf("=");
    const name = at < 0 ? pair : pair.slice(0, at);
    const value = at < 0 ? "" : pair.slice(at + 1);
    if (PUBLIC.has(decoded(name.replaceAll("+", " ")))) return [];
    const sent = value === "" ? name : value;
    return [sent, decoded(sent.replaceAll("+", " "))];
  });
}

/** A secret of the body, and whether it is a client secret. */
type Found = [secret: string, isCredential: boolean];

function inJson(text: string): Found[] {
  // Each value with whether it is a part of `fields`: those are what the application stores
  // about its users, and a field can have the name of a public member. Go matches the names of
  // members without regard to case (see namesClientSecret), so "Fields" works too.
  let left: [value: unknown, ofFields: boolean, isCredential: boolean][];
  try {
    left = [[JSON.parse(text), false, false]];
  } catch {
    return [[text, false]];
  }
  const found: Found[] = [];
  // Not a function that calls itself: a body can be nested deeply.
  for (let next = left.pop(); next !== undefined; next = left.pop()) {
    const [value, ofFields, isCredential] = next;
    if (typeof value === "string") found.push([value, isCredential]);
    else if (typeof value === "number" || (ofFields && typeof value === "boolean")) found.push([String(value), isCredential]);
    else if (Array.isArray(value)) for (const member of value) left.push([member, ofFields, isCredential]);
    else if (typeof value === "object" && value !== null) {
      for (const [name, member] of Object.entries(value)) {
        // A user field can have any name, that of a client secret too.
        if (ofFields || !PUBLIC.has(name)) left.push([member, ofFields || name.toUpperCase() === "FIELDS", !ofFields && isClientSecret(name)]);
      }
    }
  }
  return found;
}

/** Whether a text has one of the secrets in it or, with `whole`, is one of them. */
function quotes(text: string, secrets: readonly string[], whole = false): boolean {
  // Programs do not agree on what they percent-encode, so the text is decoded, as a path and as
  // a form, and not the secret encoded.
  const said = [text, decoded(text), decoded(text.replaceAll("+", " "))];
  const texts = [...new Set([...said, ...said.map((one) => one.toLowerCase())])];
  const has = (t: string, one: string) => (whole ? t === one : t.includes(one));
  return secrets.some((secret) => spellings(secret).some((one) => texts.some((t) => has(t, one) || has(t, one.toLowerCase()))));
}

/**
 * A secret as it is, and as programs write it inside a JSON string: in ASCII only or not, with
 * "<", ">" and "&" escaped or not, and with "/" as "\/" or not.
 */
function spellings(secret: string): string[] {
  const unicode = (c: string): string => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`;
  const plain = JSON.stringify(secret).slice(1, -1);
  const json = [plain, plain.replace(/[^\x00-\x7f]/g, unicode)].flatMap((one) => [one, one.replace(/[<>&]/g, unicode)]);
  // Half of a surrogate pair cannot be encoded, and is replaced on the way.
  return [...new Set([secret, secret.replace(/\p{Cs}/gu, "\ufffd"), ...json, ...json.map((one) => one.replaceAll("/", "\\/"))])];
}
