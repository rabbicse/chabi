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
    }
)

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

    __slots__ = ("__all", "__long")

    def __init__(self, path: str, headers: Mapping[str, str], body: bytes | None) -> None:
        found: list[str] = []
        media = ""
        for name, value in headers.items():
            if name.lower() == "authorization":
                found += _credentials(value)
            elif name.lower() == "content-type":
                media = value.split(";", 1)[0].strip().lower()
        found += _in_query(path.partition("?")[2])
        if body:
            text = body.decode("utf-8", "replace")
            if media == "application/x-www-form-urlencoded":
                pairs = urllib.parse.parse_qsl(text, keep_blank_values=True)
                found += [value for name, value in pairs if name not in _PUBLIC]
            else:
                found += _in_json(text)
        self.__all = tuple(secret for secret in found if secret)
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


def _in_json(text: str) -> list[str]:
    try:
        # A number is taken as it is written.
        whole = json.loads(text, parse_int=str, parse_float=str)
    except (ValueError, RecursionError):
        return [text]
    found: list[str] = []
    # Each with whether it is in ``fields``, the values of custom fields: a field can be called
    # ``name`` or ``description`` too, and its value is not public for that.
    left: list[tuple[Any, bool]] = [(whole, False)]
    while left:  # and not a function that calls itself: a body can be nested deeply
        value, custom = left.pop()
        if isinstance(value, str):
            found.append(value)
        elif isinstance(value, list):
            left += [(member, custom) for member in value]
        elif isinstance(value, dict):
            for name, member in value.items():
                if custom and isinstance(member, bool):
                    # A value like any other, although "true" is in many a harmless message.
                    found.append(json.dumps(member))
                elif custom or name not in _PUBLIC:
                    left.append((member, custom or name.casefold() == "fields"))
    return found


def _quotes(text: str, secrets: tuple[str, ...]) -> bool:
    # Programs do not agree on what they percent-encode, so the text is decoded, as a path and as
    # a form, and not the secret encoded.
    texts = {text, urllib.parse.unquote(text), urllib.parse.unquote_plus(text)}
    texts |= {one.lower() for one in texts}
    return any(
        spelling in one or spelling.lower() in one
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
