/**
 * The one place the SDK talks to Chabi. It sends a request, reads the envelope
 * (`{ data, meta }` or `{ error, meta }`) or the token endpoint's RFC 6749 shapes, and
 * raises the typed errors. Both clients sit on it; it is not exported from any entry.
 */
import { apiError, ChabiUnavailableError } from "./errors.js";
import { secretsOf } from "./secrets.js";

/** The largest answer that is read. Chabi's own answers are far smaller. */
export const MAX_BODY_BYTES = 1 << 20;

const DEFAULT_TIMEOUT_MS = 10_000;

export interface HttpOptions {
  baseUrl: string;
  fetch?: typeof globalThis.fetch;
  timeoutMs?: number;
  allowInsecureHttp?: boolean;
}

export interface CallOptions {
  /** Sent as JSON. */
  body?: unknown;
  /** JSON text, sent exactly as it is. */
  json?: string;
  /** Sent as application/x-www-form-urlencoded (the token endpoint). */
  form?: Record<string, string>;
  /** Sent as `Authorization: Bearer …`. */
  bearer?: string;
  /** Sent as the `Authorization` header, as it is. */
  authorization?: string;
  /** Extra headers. They cannot replace `Accept`, `Content-Type` or `Authorization`. */
  headers?: Record<string, string>;
}

export interface Http {
  /** Scheme, host and port of the base URL. */
  readonly origin: string;
  call<T>(method: string, path: string, options?: CallOptions): Promise<T>;
}

function isLoopback(hostname: string): boolean {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]" || hostname.endsWith(".localhost");
}

/**
 * Refuses a URL that would carry credentials or keys in the clear: `https:` always
 * passes, `http:` only for a loopback host or when the application allowed it. The
 * message names `what` and never the URL, which can hold a password.
 */
export function assertSecureUrl(url: URL, allowInsecureHttp: boolean, what: string): void {
  if (url.protocol === "https:") return;
  if (url.protocol === "http:" && (allowInsecureHttp || isLoopback(url.hostname))) return;
  throw new TypeError(`${what} must use https; http is accepted only for a loopback host or with allowInsecureHttp`);
}

/**
 * Refuses a header that cannot be sent, before fetch sees it. fetch would refuse it too,
 * with an error that quotes the value: a token with a line break in it would be printed
 * by whatever logs the error. These messages name the header and never the value.
 */
export function assertHeader(name: string, value: unknown): void {
  if (!/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(name)) throw new TypeError("a header name is not one that can be sent");
  if (typeof value !== "string" || !/^[\t\x20-\x7e\x80-\xff]*$/.test(value)) {
    throw new TypeError(`the ${name} header holds a character that cannot be sent (a line break, a control character or one above U+00FF)`);
  }
}

/**
 * A "." or ".." between slashes or backslashes, also when something follows that some servers
 * drop, or blanks come before it.
 */
const PART_OF_DOTS = /(?:^|[/\\])[\x00-\x20\x7f]*\.\.?(?:[/\\;?#\x00-\x20\x7f]|$)/;

/** Whether a text has a "." or ".." as a part of a path (see PART_OF_DOTS), as it is or percent-decoded up to so many times. */
export function hasDots(text: string, decodings: number): boolean {
  for (let i = 0; i < decodings; i++) {
    if (PART_OF_DOTS.test(text)) return true;
    text = text.replace(/%([0-7][0-9A-Fa-f])/g, (_, code: string) => String.fromCharCode(parseInt(code, 16)));
  }
  return PART_OF_DOTS.test(text);
}

/**
 * Refuses a path that could lead out from under the base URL, or that would not be sent as it
 * is. A base URL with a path of its own shares its host with something else, which must not get
 * the call, and a server on the way may decode a path before it resolves `..`. So a "." or ".."
 * as a part of the path is refused as it is, and decoded up to four times: one more than in an
 * ID, which is encoded once in its path. A query is allowed, and may have dots.
 *
 * It looks at the text, before `new URL` resolves or drops anything. The rule is the same in the
 * Go and the Python SDK (testdata/cases.json). The errors never quote the path.
 */
export function assertPath(path: string): void {
  if (!path.startsWith("/") || path.startsWith("//")) throw new TypeError("the path must start with one /");
  if (!/^[\x21-\x7e]*$/.test(path) || /[#\\]/.test(path)) {
    throw new TypeError('the path must not hold "#", a backslash, white space, a control character or one outside ASCII: percent-encode it');
  }
  if (/%(?![0-9A-Fa-f]{2})/.test(path)) throw new TypeError("the path must not hold a percent sign that is not part of an escape");
  if (hasDots(path.replace(/\?.*$/, ""), 4)) throw new TypeError('the path must stay under the base URL: it has "." or ".." as a segment');
}

/** Refuses an option that is there and is not a function. */
export function assertFunction(value: unknown, name: string): void {
  if (value !== undefined && typeof value !== "function") throw new TypeError(`${name} must be a function`);
}

/** The value of an option that must be a finite number above 0, or `fallback` when it was not given. */
export function positive(value: unknown, fallback: number, what: string): number {
  if (value === undefined) return fallback;
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) throw new TypeError(`${what} must be a number above 0`);
  return value;
}

/** The longest a timer can wait. One that is set to more ends at once. */
const MAX_TIMER_MS = 2 ** 31 - 1;

/**
 * Runs `run` for at most `timeoutMs` and then rejects with a TimeoutError. `run` gets a
 * signal that is aborted at that moment, but the limit does not depend on it: a `fetch`
 * that was passed in and does not heed its signal still cannot keep a caller waiting.
 * The timer is gone as soon as `run` has settled.
 */
export function withinTime<T>(timeoutMs: number, run: (signal: AbortSignal) => Promise<T>): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const abort = new AbortController();
    const timer = setTimeout(() => {
      const late = new Error("the time limit passed");
      late.name = "TimeoutError";
      reject(late);
      abort.abort();
    }, Math.min(timeoutMs, MAX_TIMER_MS));
    run(abort.signal)
      .then(resolve, reject)
      .finally(() => clearTimeout(timer));
  });
}

const REDIRECTS: readonly number[] = [301, 302, 303, 307, 308];

/**
 * Whether the answer to a request sent with `redirect: "manual"` is a redirect. Node
 * answers with the redirect itself and a browser with an opaque response of status 0;
 * `redirected` is a fetch that followed one against its orders.
 *
 * The SDK asks for "manual" and not "error", which some platforms refuse. Never "follow":
 * whether the Authorization header is dropped when a redirect leaves the origin depends
 * on the platform, and the body of a 307 or 308 goes along anyway.
 */
export function isRedirect(response: Response): boolean {
  return response.redirected || response.type === "opaqueredirect" || REDIRECTS.includes(response.status);
}

/** Lets go of an answer nobody will read, so that its connection is free again. */
export function discard(response: Response): void {
  response.body?.cancel().catch(() => undefined);
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** `error.details` as strings: what is not a string or a number is left out. */
function stringDetails(value: unknown): Record<string, string> | undefined {
  if (!isObject(value)) return undefined;
  const details: Record<string, string> = {};
  for (const [key, item] of Object.entries(value)) {
    if (typeof item === "string") details[key] = item;
    else if (typeof item === "number") details[key] = String(item);
  }
  return details;
}

/** `Retry-After` as whole seconds; the date form and anything else is not guessed at. */
function retryAfterSeconds(header: string | null): number | undefined {
  return header !== null && /^\d{1,9}$/.test(header.trim()) ? Number(header.trim()) : undefined;
}

/** The body as text, or undefined when it is larger than MAX_BODY_BYTES. */
export async function readBody(response: Response): Promise<string | undefined> {
  const declared = Number(response.headers.get("content-length"));
  if (declared > MAX_BODY_BYTES) {
    await response.body?.cancel().catch(() => undefined);
    return undefined;
  }
  if (response.body === null) return "";
  if (response.body === undefined) {
    // Not every platform's fetch gives the body as a stream. The text is whole by the time
    // it can be measured, so here the limit bounds what is parsed and not what is received.
    const text = await response.text();
    const tooLarge = text.length > MAX_BODY_BYTES || new TextEncoder().encode(text).byteLength > MAX_BODY_BYTES;
    return tooLarge ? undefined : text;
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > MAX_BODY_BYTES) {
      await reader.cancel().catch(() => undefined);
      return undefined;
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(bytes);
}

export function createHttp(options: HttpOptions): Http {
  let base: URL;
  try {
    base = new URL(options.baseUrl);
  } catch {
    throw new TypeError("the base URL is not a URL");
  }
  if (base.username !== "" || base.password !== "") throw new TypeError("the base URL must not hold a user name or a password");
  if (base.search !== "" || base.hash !== "") throw new TypeError("the base URL must not have a query or a fragment");
  assertSecureUrl(base, options.allowInsecureHttp === true, "the base URL");

  const origin = base.origin;
  const basePath = base.pathname.replace(/\/+$/, "");
  const prefix = origin + basePath;
  const timeoutMs = positive(options.timeoutMs, DEFAULT_TIMEOUT_MS, "timeoutMs");
  // Read once and called as a plain function: a browser's fetch refuses to be called as a method of another object.
  const customFetch = options.fetch;

  async function call<T>(method: string, path: string, callOptions: CallOptions = {}): Promise<T> {
    const { body, json, form, bearer, authorization } = callOptions;
    assertPath(path);
    if ([body, json, form].filter((one) => one !== undefined).length > 1) throw new TypeError("a call takes one of body, json and form");
    if (bearer !== undefined && authorization !== undefined) throw new TypeError("a call takes a bearer token or an Authorization header, not both");
    const hasBody = body !== undefined || json !== undefined || form !== undefined;
    if (hasBody && (method === "GET" || method === "HEAD")) throw new TypeError(`a ${method} call takes no body`);

    const url = new URL(prefix + path);
    // assertPath has refused what could lead elsewhere. This holds whatever `new URL` makes of the rest.
    if (url.origin !== origin || !url.pathname.startsWith(`${basePath}/`)) throw new TypeError("the path must stay under the base URL");

    const headers: Record<string, string> = { ...callOptions.headers };
    for (const name of Object.keys(headers)) {
      if (/^(accept|content-type|authorization)$/i.test(name)) delete headers[name];
    }
    headers["Accept"] = "application/json";
    if (bearer !== undefined) headers["Authorization"] = `Bearer ${bearer}`;
    if (authorization !== undefined) headers["Authorization"] = authorization;
    for (const [name, value] of Object.entries(headers)) assertHeader(name, value);
    let payload: string | undefined;
    if (body !== undefined || json !== undefined) {
      headers["Content-Type"] = "application/json";
      payload = json ?? JSON.stringify(body);
    } else if (form !== undefined) {
      headers["Content-Type"] = "application/x-www-form-urlencoded";
      payload = new URLSearchParams(form).toString();
    }

    const secrets = secretsOf({ authorization: headers["Authorization"], query: url.search.slice(1), json: form === undefined ? payload : undefined, form });
    // What an error says about the call: the method and the path. Not the query, a header or the body,
    // and not a path with a secret in it, such as a token that was given in place of an ID.
    const label = `${method} ${secrets.inPath(url.pathname) ? "(the path repeats a secret of the request and is not shown)" : url.pathname}`;

    const doFetch = customFetch ?? globalThis.fetch;
    let response: Response;
    let text: string | undefined;
    let redirected: boolean;
    try {
      ({ response, redirected, text } = await withinTime(timeoutMs, async (signal) => {
        const answer = await doFetch(url, {
          method,
          headers,
          body: payload,
          // Chabi never redirects, so a redirect is somebody else answering, and following
          // a 307 or 308 would send the password or the secret again, to them.
          redirect: "manual",
          signal,
        });
        const elsewhere = isRedirect(answer);
        // Nobody reads a redirect, or an answer that came after the time limit.
        const unread = elsewhere || signal.aborted;
        if (unread) discard(answer);
        return { response: answer, redirected: elsewhere, text: unread ? undefined : await readBody(answer) };
      }));
    } catch (cause) {
      // The error keeps the name and the code of `cause`, not `cause`: see safeCause.
      throw new ChabiUnavailableError("unavailable", `${label}: no answer`, { cause });
    }

    // Where it leads is not said: that is for whoever answered to choose.
    if (redirected) throw new ChabiUnavailableError("unavailable", `${label}: the answer was a redirect, which is not followed`);

    const status = response.status;
    const ok = status >= 200 && status < 300;
    const invalid = (why: string) => new ChabiUnavailableError("invalid_response", `${label}: the answer (status ${status}) ${why}`);
    // No error repeats a secret of the request, whoever answered.
    const messageOf = (said: string) =>
      secrets.quotedIn(said) ? `status ${status}; the message repeats a secret of the request and is not shown` : said;
    const requestIdOf = (said: string | null) => (said === null || secrets.inRequestId(said) ? undefined : said);
    const failure = (code: string, message: string, details?: Record<string, string>, requestId = response.headers.get("x-request-id")) =>
      apiError({
        status,
        code,
        message,
        details,
        requestId: requestIdOf(requestId),
        retryAfter: retryAfterSeconds(response.headers.get("retry-after")),
      });

    if (text === undefined) throw invalid("is too large");
    if (text === "") {
      if (ok) return undefined as T;
      throw failure("unexpected", `${label}: status ${status} with no error`);
    }

    let answer: unknown;
    try {
      answer = JSON.parse(text);
    } catch {
      throw invalid("is not JSON");
    }
    if (!isObject(answer)) throw invalid("is not a JSON object");

    const error = answer["error"];
    if (isObject(error) && typeof error["code"] === "string" && secrets.allowCode(error["code"])) {
      const meta = answer["meta"];
      const requestId = isObject(meta) && typeof meta["request_id"] === "string" ? meta["request_id"] : undefined;
      const message = typeof error["message"] === "string" ? messageOf(error["message"]) : error["code"];
      throw failure(error["code"], message, stringDetails(error["details"]), requestId);
    }
    if (typeof error === "string" && secrets.allowCode(error)) {
      // The token endpoint's shape (RFC 6749 section 5.2).
      const description = answer["error_description"];
      throw failure(error, typeof description === "string" && description !== "" ? messageOf(description) : error);
    }
    if (!ok) throw failure("unexpected", `${label}: status ${status} with no error code`);

    if (form !== undefined) return answer as T;
    if (!("data" in answer)) throw invalid("is not the documented shape");
    return answer["data"] as T;
  }

  return { origin, call };
}
