"""How a request to Chabi is built and how its answer is read. No I/O.

The blocking and the ``asyncio`` clients both use these two functions, so every
rule about a request or an answer is written once. Nothing here quotes a body or a
header value in an error: an error is often formatted into a log line.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Iterator, Mapping

from ._secrets import RequestSecrets
from .errors import ChabiError, ChabiUnavailableError, api_error

MAX_BODY_BYTES = 1 << 20
"""The most of an answer that is read (1 MiB). A longer one is not Chabi's."""

_TOKEN_CHARS = frozenset(
    "!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
)

# A "." or ".." between slashes or backslashes, also when something follows that some servers
# drop, or blanks come before it; and what decodes to one ASCII character.
_PART_OF_DOTS = re.compile(r"(?:\A|[/\\])[\x00-\x20\x7f]*\.\.?(?:[/\\;?#\x00-\x20\x7f]|\Z)")
_ESCAPE_OF_ASCII = re.compile(r"%([0-7][0-9A-Fa-f])")

_NO_ESCAPE = re.compile(r"%(?![0-9A-Fa-f]{2})")

_DECODINGS = 4


@dataclass(frozen=True)
class Request:
    """A request to send. ``path`` starts with ``/`` and is joined to the base URL.

    ``repr()`` shows the method and the path only: the headers may hold a token or
    the client secret, the body a password.
    """

    method: str
    path: str
    headers: Mapping[str, str] = field(repr=False)
    body: bytes | None = field(repr=False)


@dataclass(frozen=True)
class Response:
    """An answer as received. Header names are lower-cased by whoever builds it.

    ``repr()`` shows the status only: the body may hold tokens.
    """

    status: int
    headers: Mapping[str, str] = field(repr=False)
    body: bytes = field(repr=False)
    # The request it answers, where the SDK set it: no error repeats a secret of that one.
    request: Request | None = field(default=None, repr=False, compare=False)


def build(
    method: str,
    path: str,
    *,
    body: Any = None,
    json_text: str | None = None,
    form: Mapping[str, str] | None = None,
    bearer: str | None = None,
    authorization: str | None = None,
    headers: Mapping[str, str] | None = None,
) -> Request:
    """The request for one call.

    ``body`` is sent as JSON, ``json_text`` is JSON already and is sent as it is,
    ``form`` is sent as a URL-encoded form; ``bearer`` is an access token,
    ``authorization`` a whole header value. A header value with a line break is
    refused, so a value cannot add a header of its own.
    """
    if sum(given is not None for given in (body, json_text, form)) > 1:
        raise TypeError("give one of body, json_text and form")
    if bearer is not None and authorization is not None:
        raise TypeError("give bearer or authorization, not both")
    verb = method.upper()
    if not (verb.isascii() and verb.isalpha()):
        raise ValueError("method must be letters only")
    check_path(path)

    out: dict[str, str] = {"Accept": "application/json"}
    data: bytes | None = None
    if body is not None:
        json_text = to_json(body)
    if json_text is not None:
        data = json_text.encode("utf-8")
        out["Content-Type"] = "application/json"
    elif form is not None:
        try:
            data = urllib.parse.urlencode(form).encode("ascii")
        except UnicodeError:
            # A lone surrogate. The error holds the whole value, so it is dropped here
            # and a fixed one is raised below, outside this block.
            data = None
        if data is None:
            raise ValueError("a form value cannot be encoded")
        out["Content-Type"] = "application/x-www-form-urlencoded"
    if bearer is not None:
        if not bearer:
            raise ValueError("bearer is empty")
        out["Authorization"] = "Bearer " + bearer
    elif authorization is not None:
        out["Authorization"] = authorization
    return add_headers(Request(verb, path, out, data), headers or {})


def add_headers(request: Request, headers: Mapping[str, str]) -> Request:
    """The request with these headers too. One that it has already, or that ``check_headers`` refuses, is a ``ValueError``."""
    out = dict(request.headers)
    seen = {name.lower() for name in out}
    for name, value in headers.items():
        if name.lower() in seen:
            raise ValueError("a header is given twice")
        seen.add(name.lower())
        out[name] = value
    check_headers(out)
    return replace(request, headers=out)


def to_json(body: Any) -> str:
    """The JSON text of a request body. All of it is ASCII; NaN and infinity are refused."""
    return json.dumps(body, separators=(",", ":"), allow_nan=False)


def decodings(text: str, decode: Callable[[str], str] = urllib.parse.unquote) -> Iterator[str]:
    """The text as it is, and as whoever decodes it once, twice and so on would read it."""
    yield text
    for _ in range(_DECODINGS):
        decoded = decode(text)
        if decoded == text:
            return
        yield decoded
        text = decoded


def has_dots(text: str, times: int) -> bool:
    """Whether a text has a ``.`` or ``..`` as a part of a path (see ``_PART_OF_DOTS``), as it is or
    percent-decoded up to so many times.
    """
    for _ in range(times):
        if _PART_OF_DOTS.search(text):
            return True
        text = _ESCAPE_OF_ASCII.sub(lambda escape: chr(int(escape[1], 16)), text)
    return _PART_OF_DOTS.search(text) is not None


def check_path(path: str) -> None:
    """Raise ``ValueError`` for a path that could lead anywhere but below the base URL.

    The path is joined to the base URL and sent as it is, so a segment ``..`` would be
    resolved by whatever answers there: a base URL with a path of its own shares its
    host with something else, which must not get this request. A segment ``.`` or
    ``..`` is refused wherever it is before the query, also when it is percent-encoded, up to four
    times (one more than in an ID, which is encoded once in its path), and when something follows
    that some servers drop: a ``;``, a space or a control character, an encoded ``?`` or ``#``. So
    is a backslash, which some servers read as a slash, a ``#``, which starts a fragment, and a
    ``%`` that starts no escape. The rule is the same in the Go and the TypeScript SDK
    (``testdata/cases.json``). The path is not quoted in the error.
    Transports call this again before sending, for a request not made by ``build``.
    """
    if not path.startswith("/"):
        raise ValueError("path must start with /")
    if not path.isascii() or any(ch <= " " or ch == "\x7f" for ch in path):
        raise ValueError("path must not contain spaces, control or non-ASCII characters")
    if "#" in path:
        # urllib drops it and all that follows, so what is sent would not be what is checked below.
        raise ValueError("path must not contain a fragment")
    if path.startswith("//"):
        raise ValueError("path must start with one /, not with a host")
    if "\\" in path:
        raise ValueError("path must not contain a backslash")
    if _NO_ESCAPE.search(path):
        raise ValueError("path must not contain a percent sign that is not part of an escape")
    if has_dots(path.split("?", 1)[0], 4):
        raise ValueError("path must stay under the base URL: it has a segment that is . or ..")


def check_headers(headers: Mapping[str, str]) -> None:
    """Raise ``ValueError`` for a header that could add a line of its own.

    A value with CR, LF, NUL or another control character is refused, and so is a
    name that is not a token. The value is never quoted in the error: it may be a
    token. Transports call this again before sending, for a request that was not
    made by ``build``.
    """
    for name, value in headers.items():
        if not name or not all(ch in _TOKEN_CHARS for ch in name):
            raise ValueError("a header name is not valid")
        if any((ch < " " and ch != "\t") or ch == "\x7f" or ch > "\xff" for ch in value):
            raise ValueError(f"the value of header {name} contains a character that is not allowed")


def read(response: Response, *, plain: bool = False) -> Any:
    """What an answer says: its data, or the error it is.

    An enveloped answer (``{"data": …, "meta": …}``) returns ``data``. With ``plain``
    a successful answer returns the object itself (the token endpoint, the key set).
    An error answer raises ``ChabiApiError`` with Chabi's code; an answer that is not
    one of Chabi's shapes raises ``ChabiUnavailableError("invalid_response")``.
    No error repeats a secret of the request, when the answer says which one it is for.
    """
    status = response.status
    ok = 200 <= status < 300
    asked = response.request
    secrets = RequestSecrets(asked.path, asked.headers, asked.body) if asked else RequestSecrets("", {}, None)

    def message_of(said: str) -> str:
        if secrets.quoted_in(said):
            return f"status {status}; the message repeats a secret of the request and is not shown"
        return said

    def request_id_of(said: object) -> str | None:
        return said if isinstance(said, str) and said and not secrets.in_request_id(said) else None

    request_id = request_id_of(response.headers.get("x-request-id"))
    retry_after = _retry_after(response.headers.get("retry-after"))

    def unexpected() -> ChabiError:
        return api_error(
            status, "unexpected", _unexpected(status), request_id=request_id, retry_after=retry_after
        )

    def unusable(why: str) -> ChabiError:
        """For an error whose code cannot be one, or repeats a secret."""
        return _invalid(why) if ok else unexpected()

    if len(response.body) > MAX_BODY_BYTES:
        raise _invalid("the answer is too large")
    if not response.body:
        if ok:
            return None
        raise unexpected()
    parsed = True
    answer: Any = None
    try:
        answer = json.loads(response.body.decode("utf-8"))
    except (ValueError, RecursionError):
        parsed = False
    if not parsed:
        # Raised outside the except block: the parser's error holds the whole body,
        # and would otherwise stay on this error as its __context__.
        raise _invalid("the answer is not JSON")
    if not isinstance(answer, dict):
        raise _invalid("the answer is not a JSON object")

    error = answer.get("error")
    if isinstance(error, dict):
        code = error.get("code")
        if not isinstance(code, str) or not code:
            raise _invalid("the error has no code")
        if not secrets.allow_code(code):
            raise unusable("the error has no code")
        message = error.get("message")
        details = error.get("details")
        meta = answer.get("meta")
        from_meta = meta.get("request_id") if isinstance(meta, dict) else None
        raise api_error(
            status,
            code,
            message_of(message) if isinstance(message, str) else "",
            details={
                name: value
                for name, value in (details.items() if isinstance(details, dict) else ())
                if isinstance(name, str) and isinstance(value, str)
            },
            request_id=request_id_of(from_meta) if isinstance(from_meta, str) and from_meta else request_id,
            retry_after=retry_after,
        )
    if isinstance(error, str) and error:
        if not secrets.allow_code(error):
            raise unusable("the error is not a code")
        description = answer.get("error_description")
        raise api_error(
            status,
            error,
            message_of(description) if isinstance(description, str) and description else error,
            request_id=request_id,
            retry_after=retry_after,
        )
    if error is not None:
        raise _invalid("the error is not an object or a code")
    if not ok:
        raise unexpected()
    if plain:
        return answer
    if "data" not in answer and "meta" not in answer:
        raise _invalid("the answer is not an envelope")
    return answer.get("data")


def _invalid(message: str) -> ChabiUnavailableError:
    return ChabiUnavailableError("invalid_response", message)


def _unexpected(status: int) -> str:
    return f"an answer with status {status} and no error code"


def _retry_after(value: str | None) -> int | None:
    """``Retry-After`` in seconds, when it is a number of seconds."""
    if value is None:
        return None
    text = value.strip()
    if text.isascii() and text.isdigit() and len(text) <= 9:
        return int(text)
    return None
