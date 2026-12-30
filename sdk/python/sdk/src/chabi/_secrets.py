"""What a request sent that no error may show, and how a text that repeats it is found. No I/O.

What answers may not be Chabi: a proxy, or a server for debugging, can repeat a header or a body
in an answer of Chabi's shape. An error with that text would put a token into a log line. The
rule is the same in the Go and the TypeScript SDK.
"""

from __future__ import annotations

import base64
import json
import re
import urllib.parse
from typing import Any, Mapping

# The members of a request that an error may show. The value of every other one counts as a
# secret, also of one that this SDK does not know.
_PUBLIC = frozenset(
    {
        "client_id",
        "email",
        "name",
        "redirect_uri",
        "scope",
        "grant_type",
        "response_type",
        "code_challenge",
        "code_challenge_method",
        "description",
        "limit",
        "offset",
        "expires_in_seconds",
        "status",
    }
)

CLIENT_SECRET = frozenset({"client_secret", "clientsecret"})
# What the SSO routes call the secret of the application that shows the sign-in page.
SIGN_IN_CLIENT_SECRET = frozenset({"sign_in_client_secret", "signinclientsecret"})

# From this many bytes on a secret is looked for inside a code or a path too.
_LONG = 16

_HALF_OF_A_PAIR = re.compile("[\ud800-\udfff]")

_CODE = re.compile(r"[0-9A-Za-z_.-]{1,64}\Z")


class RequestSecrets:
    """The secrets of one request: the credentials of its ``Authorization`` header, together and
    the password of Basic alone, and what its body and its query have in members that are not
    public.

    An object, so that a tool which prints the variables of a traceback does not print them.
    """

    __slots__ = ("__all", "__long", "__kept")

    def __init__(self, path: str, headers: Mapping[str, str], body: bytes | None) -> None:
        kept: list[str] = []  # credentials, and what the query has
        found: list[tuple[str, str]] = []  # what the body has, each with the name of its member
        media = ""
        for name, value in headers.items():
            if name.lower() == "authorization":
                kept += _credentials(value)
            elif name.lower() == "content-type":
                media = value.split(";", 1)[0].strip().lower()
        kept += _in_query(path.partition("?")[2])
        if body:
            text = body.decode("utf-8", "replace")
            if media == "application/x-www-form-urlencoded":
                pairs = urllib.parse.parse_qsl(text, keep_blank_values=True)
                found += [(name, value) for name, value in pairs if name not in _PUBLIC]
            else:
                found += _in_json(text)
        kept += [value for name, value in found if name.casefold() in CLIENT_SECRET | SIGN_IN_CLIENT_SECRET]
        self.__kept = tuple(secret for secret in kept if secret)
        self.__all = self.__kept + tuple(value for _, value in found if value)
        # A short one, such as a password, may well be a part of a good code or path, and is
        # compared with the whole of it.
        self.__long = tuple(
            secret for secret in self.__all if len(secret.encode("utf-8", "replace")) >= _LONG
        )

    def quoted_in(self, text: str) -> bool:
        """Whether a text has one of them in it, whole: as it is, or escaped for JSON or for a
        URL, in any letter case. A part of a secret is not noticed.
        """
        return _quotes(text, self.__all)

    def in_request_id(self, request_id: str) -> bool:
        """Whether the request ID of an answer repeats one. A short value of the body, such as a small
        number, is in many an ID by chance: it counts only when it is the whole of it.
        """
        return _quotes(request_id, self.__kept + self.__long) or _quotes(request_id, self.__all, whole=True)

    def allow_code(self, code: str) -> bool:
        """Whether the error code of an answer can be one. Codes are printed, so text that is
        none, such as a request that came back, is not taken for one.
        """
        return _CODE.match(code) is not None and code not in self.__all and not _quotes(code, self.__long)

    def in_path(self, path: str) -> bool:
        """Whether a path has one of them in it, such as a token that was given in place of an ID."""
        return _quotes(path, self.__long) or any(
            urllib.parse.unquote(segment) in self.__all for segment in path.split("/")
        )


def _credentials(authorization: str) -> list[str]:
    scheme, blank, credentials = authorization.partition(" ")
    if not blank:
        return [scheme]
    credentials = credentials.strip(" \t")
    found = [credentials]
    if scheme.lower() == "basic":
        try:
            pair = base64.b64decode(credentials).decode("utf-8", "replace")
        except ValueError:
            pair = ""
        found.append(pair.partition(":")[2])
    return found


def _in_query(query: str) -> list[str]:
    """The query is the application's own text: what comes after a semicolon counts as a pair
    too, and a name without a value is taken for a value.
    """
    found: list[str] = []
    for whole in query.split("&"):
        for pair in {whole, *whole.split(";")}:
            name, _, value = pair.partition("=")
            if urllib.parse.unquote_plus(name) not in _PUBLIC:
                found += [value or name, urllib.parse.unquote_plus(value or name)]
    return found


def _in_json(text: str) -> list[tuple[str, str]]:
    """Each value with the name of the member of the body that it is in."""
    try:
        # A number is taken as it is written.
        body = json.loads(text, parse_int=str, parse_float=str)
    except (ValueError, RecursionError):
        return [("", text)]
    found: list[tuple[str, str]] = []
    # Each with the member that it is in, and whether that is ``fields``, the values of custom
    # fields: a field can be called ``name`` or ``description`` too, and its value is not public for that.
    left: list[tuple[Any, str, bool]] = [(body, "", False)]
    while left:  # and not a function that calls itself: a body can be nested deeply
        value, inside, custom = left.pop()
        if isinstance(value, str):
            found.append((inside, value))
        elif custom and isinstance(value, bool):
            # A value like any other, although "true" is in many a harmless message.
            found.append((inside, json.dumps(value)))
        elif isinstance(value, list):
            left += [(member, inside, custom) for member in value]
        elif isinstance(value, dict):
            left += [
                (member, inside if custom else name, custom or name.casefold() == "fields")
                for name, member in value.items()
                if custom or name not in _PUBLIC
            ]
    return found


def _quotes(text: str, secrets: tuple[str, ...], *, whole: bool = False) -> bool:
    # Programs do not agree on what they percent-encode, so the text is decoded, as a path and as
    # a form, and not the secret encoded.
    texts = {text, urllib.parse.unquote(text), urllib.parse.unquote_plus(text)}
    texts |= {one.lower() for one in texts}
    return any(
        one in (spelling, spelling.lower()) if whole else spelling in one or spelling.lower() in one
        for secret in secrets
        for spelling in _spellings(secret)
        for one in texts
    )


def _spellings(secret: str) -> set[str]:
    """A secret as it is, and as programs write it inside a JSON string: in ASCII only or not, with
    ``<``, ``>`` and ``&`` escaped or not, and with ``/`` as ``\\/`` or not.
    """
    found = {json.dumps(secret, ensure_ascii=False)[1:-1], json.dumps(secret)[1:-1]}
    found |= {one.replace("<", r"\u003c").replace(">", r"\u003e").replace("&", r"\u0026") for one in found}
    found |= {one.replace("/", r"\/") for one in found}
    # Half of a surrogate pair cannot be encoded, and is replaced on the way.
    return found | {secret, _HALF_OF_A_PAIR.sub("\ufffd", secret)}
