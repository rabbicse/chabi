"""The operations the clients share: what each one sends, and how its answer is read. No I/O.

``build_<operation>`` makes the request and ``read_<operation>`` turns the answer into a
result; the blocking and the ``asyncio`` clients only send what lies between. Chabi
refuses a JSON body with a member it does not know, so every body is built member by
member. No error here holds an argument or a value of an answer: it names the argument
or the member.

New, not independently reviewed, not published yet.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import re
import unicodedata
import urllib.parse
from dataclasses import replace
from typing import Any, Callable, Mapping, Sequence, TypeVar

from ._secrets import CLIENT_SECRET, SIGN_IN_CLIENT_SECRET
from ._version import __version__
from ._wire import Request, Response, build, check_headers, decodings, has_dots, read, to_json
from .errors import ChabiApiError, ChabiUnavailableError, SpentRefreshError
from .pkce import Pkce, same_string
from .types import (
    Authorization,
    DeviceGrant,
    FieldValue,
    Forwarded,
    Group,
    Introspection,
    Invitation,
    InvitationInfo,
    Profile,
    Role,
    SentInvitation,
    SignUpField,
    Tokens,
    TotpSetup,
    User,
    field_values,
)

_T = TypeVar("_T")

Identify = Callable[[dict[str, Any]], tuple[dict[str, Any], str | None]]
"""How a client says which application it is: from the body of a call, the body to send
and the ``Authorization`` value, if it has one."""

_REGISTER = ("POST", "/api/v1/auth/register")
_INSPECT_INVITATION = ("POST", "/api/v1/auth/invitations/inspect")
_ACCEPT_INVITATION = ("POST", "/api/v1/auth/invitations/accept")
_LOGIN = ("POST", "/api/v1/auth/login")
_LOGIN_MFA = ("POST", "/api/v1/auth/login/mfa")
_ENROLL = ("POST", "/api/v1/auth/login/mfa/enroll")
_REFRESH = ("POST", "/api/v1/auth/refresh")
_LOGOUT = ("POST", "/api/v1/auth/logout")
_INTROSPECT = ("POST", "/api/v1/auth/introspect")
_PROFILE = ("GET", "/api/v1/users/me")
_UPDATE_PROFILE = ("PATCH", "/api/v1/users/me")
_SIGN_UP_FIELDS = ("GET", "/api/v1/auth/sign-up-fields")
_AUTHORIZE = ("POST", "/api/v1/oauth/authorize")
_TOKEN = ("POST", "/api/v1/oauth/token")

# The operations on groups. ``path_for`` puts the IDs in.
CREATE_GROUP = ("POST", "/api/v1/tenants/{tenant_id}/groups")
LIST_GROUPS = ("GET", "/api/v1/tenants/{tenant_id}/groups")
GET_GROUP = ("GET", "/api/v1/tenants/{tenant_id}/groups/{id}")
UPDATE_GROUP = ("PATCH", "/api/v1/tenants/{tenant_id}/groups/{id}")
DELETE_GROUP = ("DELETE", "/api/v1/tenants/{tenant_id}/groups/{id}")
LIST_GROUP_ROLES = ("GET", "/api/v1/tenants/{tenant_id}/groups/{id}/roles")
ASSIGN_GROUP_ROLE = ("PUT", "/api/v1/tenants/{tenant_id}/groups/{id}/roles/{role_id}")
UNASSIGN_GROUP_ROLE = ("DELETE", "/api/v1/tenants/{tenant_id}/groups/{id}/roles/{role_id}")
LIST_GROUP_MEMBERS = ("GET", "/api/v1/tenants/{tenant_id}/groups/{id}/members")
ADD_GROUP_MEMBER = ("PUT", "/api/v1/tenants/{tenant_id}/groups/{id}/members/{user_id}")
REMOVE_GROUP_MEMBER = ("DELETE", "/api/v1/tenants/{tenant_id}/groups/{id}/members/{user_id}")
LIST_USER_GROUPS = ("GET", "/api/v1/tenants/{tenant_id}/users/{id}/groups")

# The operations on invitations. Chabi takes no Idempotency-Key for them.
CREATE_INVITATION = ("POST", "/api/v1/tenants/{tenant_id}/invitations")
LIST_INVITATIONS = ("GET", "/api/v1/tenants/{tenant_id}/invitations")
GET_INVITATION = ("GET", "/api/v1/tenants/{tenant_id}/invitations/{id}")
RESEND_INVITATION = ("POST", "/api/v1/tenants/{tenant_id}/invitations/{id}/resend")
REVOKE_INVITATION = ("DELETE", "/api/v1/tenants/{tenant_id}/invitations/{id}")

ROUTES: tuple[tuple[str, str], ...] = (
    _REGISTER,
    _INSPECT_INVITATION,
    _ACCEPT_INVITATION,
    _LOGIN,
    _LOGIN_MFA,
    _ENROLL,
    _REFRESH,
    _LOGOUT,
    _INTROSPECT,
    _PROFILE,
    _UPDATE_PROFILE,
    _SIGN_UP_FIELDS,
    _AUTHORIZE,
    _TOKEN,
    CREATE_GROUP,
    LIST_GROUPS,
    GET_GROUP,
    UPDATE_GROUP,
    DELETE_GROUP,
    LIST_GROUP_ROLES,
    ASSIGN_GROUP_ROLE,
    UNASSIGN_GROUP_ROLE,
    LIST_GROUP_MEMBERS,
    ADD_GROUP_MEMBER,
    REMOVE_GROUP_MEMBER,
    LIST_USER_GROUPS,
    CREATE_INVITATION,
    LIST_INVITATIONS,
    GET_INVITATION,
    REVOKE_INVITATION,
    RESEND_INVITATION,
)
"""Every route the builders use."""

SESSION_ENDING_CODES = frozenset(
    {"invalid_refresh_token", "refresh_token_reused", "invalid_grant", "account_disabled"}
)
"""The answers to a refresh that end the session. Every other failure leaves it as it was.

``account_disabled`` is one of them because Chabi spends the refresh token before it looks
at the account: sent again, the token would look stolen."""

_OWN_AGENT = f"chabi-sdk-python/{__version__}"
_MAX_AGENT = 512

_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})

# The names a field can have. Any other one is sent for Chabi to refuse, and is in no error here.
_FIELD_NAME = re.compile(r"[a-z][a-z0-9_]{0,39}")

# Chabi's integers are 64 bits wide; a longer one would not fit the float of a time.
_MAX_COUNT = (1 << 63) - 1


# -- what the application passed in ---------------------------------------


def need(value: object, name: str) -> str:
    """``value`` when it is a string that is not empty. The error names it and does not show it."""
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a string")
    if not value:
        raise ValueError(f"{name} must not be empty")
    return value


def _put_text(body: dict[str, Any], name: str, value: object) -> None:
    if value is None:
        return
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a string")
    body[name] = value


def _put_flag(body: dict[str, Any], name: str, value: object) -> None:
    if value is None:
        return
    if not isinstance(value, bool):
        raise TypeError(f"{name} must be True or False")
    body[name] = value


def _put_number(body: dict[str, Any], name: str, value: object) -> None:
    if value is None:
        return
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"{name} must be a whole number")
    body[name] = value


def _put_texts(body: dict[str, Any], name: str, value: object) -> None:
    """A list of strings. A string alone is refused: to Python it is a sequence of strings too."""
    if value is None:
        return
    if (
        isinstance(value, (str, bytes, bytearray))
        or not isinstance(value, Sequence)
        or not all(isinstance(one, str) for one in value)
    ):
        raise TypeError(f"{name} must be a list of strings")
    body[name] = list(value)


def _put_fields(body: dict[str, Any], fields: object) -> None:
    """The values of custom fields. ``None`` as a value stays: it removes the one the user has.

    Whether Chabi knows a name, and what a value may be, is Chabi's to say. Only what cannot be
    sent exactly is refused here: a ``float`` above all, also one that is whole.
    """
    if fields is None:
        return
    if not isinstance(fields, Mapping):
        raise TypeError("fields must be a mapping from the names of fields to values")
    values: dict[str, FieldValue | None] = {}
    for name, value in fields.items():
        if not isinstance(name, str):
            raise TypeError("the name of a field must be a string")
        if value is not None and not isinstance(value, (str, int)):  # a bool is an int
            member = f"fields.{name}" if _FIELD_NAME.fullmatch(name) else "a value in fields"
            raise TypeError(f"{member} must be a string, a whole number (int), True, False or None")
        values[name] = value
    # An empty one says nothing, and a Chabi that is older than the fields would refuse it.
    if values:
        body["fields"] = values




def _has_member(body: Any, names: frozenset[str]) -> bool:
    """Whether Chabi would read a member of one of these names from this JSON body.

    Go matches the members of a JSON object without regard to case, by Unicode folding
    (so U+017F, the long s, is an s); ``casefold`` folds at least as much for these.
    Only the members of the body itself are looked at: Chabi reads no nested one as a
    secret. The camel-case names are there as slips for the same thing.
    """
    return isinstance(body, dict) and any(name.casefold() in names for name in body)


def refuse_client_secret(body: Any) -> None:
    """Raise ``ValueError`` when Chabi would read a client secret from this JSON body."""
    if _has_member(body, CLIENT_SECRET | SIGN_IN_CLIENT_SECRET):
        raise ValueError(
            "the public client does not send a client secret: it belongs on a server, "
            "never in code that runs on a user's device"
        )


def refuse_own_secret(body: Any, client_secret: str, bearer: str | None) -> None:
    """Raise ``ValueError`` for a JSON body that holds the client secret of a confidential client.

    The secret is found as a whole string: a value or the name of a member, at any depth. A
    longer string that contains it is not looked into. A member ``client_secret`` is refused
    too, whatever its value, but not with ``bearer``: a management call can carry the secret
    of an identity provider under that name.
    """
    if (bearer is None and _has_member(body, CLIENT_SECRET)) or to_json(client_secret) in to_json(body):
        raise ValueError(
            "the body holds a client secret: this client sends its own in the Authorization "
            "header, and nowhere else"
        )


def refuse_secret_in_path(path: str, client_secret: str) -> None:
    """Raise ``ValueError`` for a path or a query that holds the client secret, also percent-encoded.

    Unlike a body, a path is written into logs on its way.
    """
    # In a query a plus is a space, for those who read it as a form.
    for decode in (urllib.parse.unquote, urllib.parse.unquote_plus):
        if any(client_secret in text for text in decodings(path, decode)):
            raise ValueError("the path holds the client secret: it goes in the Authorization header, and nowhere else")


def basic_authorization(client_id: str, client_secret: str) -> str:
    """The ``Authorization`` value of HTTP Basic. ``ValueError`` for what Chabi would read as something else.

    Chabi decodes it, reads it as UTF-8 and splits it at the first colon, with no
    percent-decoding. A control character is refused as well: the usual one is the line
    break at the end of a file that the secret was read from.
    """
    for name, value in (("client_id", client_id), ("client_secret", client_secret)):
        if any(unicodedata.category(ch) in ("Cc", "Cs") for ch in need(value, name)):
            raise ValueError(f"{name} holds a line break or another character that cannot be sent")
    if ":" in client_id:
        raise ValueError("client_id must not hold a colon: HTTP Basic ends the client ID there")
    pair = f"{client_id}:{client_secret}".encode("utf-8")
    return "Basic " + base64.b64encode(pair).decode("ascii")


def _is_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return "%" not in value  # an IPv6 zone: it means something on one machine only, and Chabi refuses it


def forwarded_headers(forwarded: Forwarded | None) -> dict[str, str]:
    """The headers of a confidential client that say who the call is made for. No error shows a value: a user wrote it."""
    headers = {"User-Agent": _OWN_AGENT}
    if forwarded is None:
        return headers
    if not isinstance(forwarded, Forwarded):
        raise TypeError("forwarded must be a Forwarded, with ip and user_agent")
    if forwarded.ip is not None:
        if not isinstance(forwarded.ip, str):
            raise TypeError("forwarded.ip must be a string")
        # Chabi takes what follows the last comma, and ignores what is not an address: a
        # list or a slip would silently become another address.
        if not _is_address(forwarded.ip):
            raise ValueError("forwarded.ip must be one IPv4 or IPv6 address, with no port and no zone")
        headers["X-Forwarded-For"] = forwarded.ip
    if forwarded.user_agent is not None:
        if not isinstance(forwarded.user_agent, str):
            raise TypeError("forwarded.user_agent must be a string")
        if forwarded.user_agent:
            # All of it is checked, not only the part that is sent.
            check_headers({"User-Agent": forwarded.user_agent})
            headers["User-Agent"] = forwarded.user_agent[:_MAX_AGENT]
    return headers


# -- requests -------------------------------------------------------------


def _post(identify: Identify, route: tuple[str, str], body: dict[str, Any]) -> Request:
    """A JSON call that carries the application's identification."""
    identified, authorization = identify(body)
    return build(*route, body=identified, authorization=authorization)


def build_register(
    identify: Identify,
    email: str,
    password: str,
    name: str | None = None,
    fields: Mapping[str, FieldValue | None] | None = None,
) -> Request:
    body: dict[str, Any] = {"email": need(email, "email"), "password": need(password, "password")}
    _put_text(body, "name", name)
    _put_fields(body, fields)
    return _post(identify, _REGISTER, body)


def build_inspect_invitation(identify: Identify, token: str) -> Request:
    return _post(identify, _INSPECT_INVITATION, {"token": need(token, "token")})


def build_accept_invitation(
    identify: Identify,
    token: str,
    password: str,
    name: str | None = None,
    fields: Mapping[str, FieldValue | None] | None = None,
) -> Request:
    body: dict[str, Any] = {"token": need(token, "token"), "password": need(password, "password")}
    _put_text(body, "name", name)
    _put_fields(body, fields)
    return _post(identify, _ACCEPT_INVITATION, body)


def build_login(
    identify: Identify, email: str, password: str, *, device_token: str | None = None
) -> Request:
    body: dict[str, Any] = {"email": need(email, "email"), "password": need(password, "password")}
    _put_text(body, "device_token", device_token)
    return _post(identify, _LOGIN, body)


def _second_step(
    mfa_token: str | None, enrollment_token: str | None, mfa_code: str | None
) -> dict[str, str]:
    """The members of a second step: one of the two tokens, and a code."""
    if (mfa_token is None) == (enrollment_token is None):
        raise ValueError("give either mfa_token or enrollment_token")
    if mfa_code is None:
        raise ValueError("give the mfa_code with the token")
    name, token = ("mfa_token", mfa_token) if enrollment_token is None else ("enrollment_token", enrollment_token)
    return {name: need(token, name), "mfa_code": need(mfa_code, "mfa_code")}


def build_login_mfa(
    identify: Identify,
    mfa_token: str | None,
    mfa_code: str | None,
    *,
    enrollment_token: str | None = None,
    device_token: str | None = None,
    remember_device: bool | None = None,
) -> Request:
    body: dict[str, Any] = dict(_second_step(mfa_token, enrollment_token, mfa_code))
    _put_text(body, "device_token", device_token)
    _put_flag(body, "remember_device", remember_device)
    return _post(identify, _LOGIN_MFA, body)


def build_enroll(identify: Identify, enrollment_token: str) -> Request:
    return _post(identify, _ENROLL, {"enrollment_token": need(enrollment_token, "enrollment_token")})


def build_refresh(identify: Identify, refresh_token: str) -> Request:
    return _post(identify, _REFRESH, {"refresh_token": need(refresh_token, "refresh_token")})


def build_logout(identify: Identify, refresh_token: str) -> Request:
    return _post(identify, _LOGOUT, {"refresh_token": need(refresh_token, "refresh_token")})


def build_introspect(identify: Identify, token: str) -> Request:
    return _post(identify, _INTROSPECT, {"token": need(token, "token")})


def build_profile(access_token: str) -> Request:
    return build(*_PROFILE, bearer=need(access_token, "access_token"))


def build_update_profile(
    access_token: str, name: str | None = None, fields: Mapping[str, FieldValue | None] | None = None
) -> Request:
    body: dict[str, Any] = {}
    _put_text(body, "name", name)
    _put_fields(body, fields)
    return build(*_UPDATE_PROFILE, body=body, bearer=need(access_token, "access_token"))


def build_sign_up_fields(identify: Identify) -> Request:
    """The one GET that says which application asks: a public one in the query, a confidential one as always."""
    query, authorization = identify({})
    method, path = _SIGN_UP_FIELDS
    return build(
        method, f"{path}?{urllib.parse.urlencode(query)}" if query else path, authorization=authorization
    )


def build_authorize(
    client_id: str,
    state: str,
    redirect_uri: str,
    pkce: Pkce,
    *,
    email: str | None = None,
    password: str | None = None,
    mfa_token: str | None = None,
    mfa_code: str | None = None,
    enrollment_token: str | None = None,
    scope: str | None = None,
    nonce: str | None = None,
    device_token: str | None = None,
    remember_device: bool | None = None,
) -> Request:
    """The authorization request. ``read_authorize`` needs the same ``state``.

    It takes the client ID and no ``Identify``: for every kind of application this route
    reads ``client_id`` from the body and no ``Authorization`` header, and a secret is not
    sent to a route that does not read it.
    """
    if not isinstance(pkce, Pkce):
        raise TypeError("pkce must be the pair that create_pkce made")
    if pkce.method != "S256":
        raise ValueError("pkce.method must be S256")
    body: dict[str, Any] = {
        "client_id": client_id,
        "redirect_uri": need(redirect_uri, "redirect_uri"),
        "response_type": "code",
        "state": state,
        "code_challenge": need(pkce.challenge, "pkce.challenge"),
        "code_challenge_method": "S256",
    }
    # Chabi refuses a request that mixes the two steps, so the second goes without the password.
    if mfa_token is None and mfa_code is None and enrollment_token is None:
        if email is None or password is None:
            raise ValueError("give either email and password, or a token of a second step and mfa_code")
        body["email"], body["password"] = need(email, "email"), need(password, "password")
    elif email is not None or password is not None:
        raise ValueError("give either email and password, or a token of a second step and mfa_code")
    else:
        body.update(_second_step(mfa_token, enrollment_token, mfa_code))
    _put_text(body, "scope", scope)
    _put_text(body, "nonce", nonce)
    _put_text(body, "device_token", device_token)
    _put_flag(body, "remember_device", remember_device)
    return build(*_AUTHORIZE, body=body)


def build_exchange_code(identify: Identify, code: str, redirect_uri: str, verifier: str) -> Request:
    form, authorization = identify(
        {
            "grant_type": "authorization_code",
            "code": need(code, "code"),
            "redirect_uri": need(redirect_uri, "redirect_uri"),
            "code_verifier": need(verifier, "verifier"),
        }
    )
    return build(*_TOKEN, form=form, authorization=authorization)


def build_client_credentials(identify: Identify) -> Request:
    form, authorization = identify({"grant_type": "client_credentials"})
    return build(*_TOKEN, form=form, authorization=authorization)


def _is_authorize(path: str) -> bool:
    """Whether this is the path of the authorize route.

    Also when it is written with another case, more slashes, a ``;`` and what follows it, or
    percent-encoding. Not every way a server on the path may read it: one that drops an
    encoded ``?``, a space or a control character with all that follows sees this route in a
    path that this function does not.
    """
    route = [part for part in _AUTHORIZE[1].split("/") if part]
    return any(
        [part.split(";", 1)[0].casefold() for part in text.split("/") if part] == route
        for text in decodings(path.split("?", 1)[0])
    )


def build_request(
    identify: Identify | None,
    method: str,
    path: str,
    *,
    body: Any = None,
    bearer: str | None = None,
    check_body: Callable[[Any], None] | None = None,
) -> Request:
    """A call of any other route.

    With ``bearer`` the call is the user's. Without it, it carries the application's
    identification, unless ``identify`` is ``None`` or the method is GET. The part of it that
    is an ``Authorization`` value holds the client secret: that goes only with a POST, and
    never to the authorize route, whatever the caller asked for: Chabi does not read it there.
    Some other POST routes do not read it either; ``identify`` ``None`` is for those.
    ``check_body`` gets the body, read back from the very text that is sent, and raises to
    refuse it.
    """
    verb = method.upper()
    if verb not in _METHODS:
        raise ValueError("method must be GET, POST, PUT, PATCH or DELETE")
    if body is not None and verb == "GET":
        raise ValueError("a GET request has no body")
    # The application's object is turned into JSON once, here. From then on only the text
    # counts: an object cannot show one body to the check and another one to the encoder.
    text = None if body is None else to_json(body)
    authorization = None
    if bearer is not None:
        need(bearer, "bearer")
    elif identify is not None and verb != "GET":
        members = None if text is None else json.loads(text)
        if isinstance(members, dict):
            identified, authorization = identify(members)
            text = to_json(identified)
        else:
            _, authorization = identify({})
        if verb != "POST" or _is_authorize(path):
            authorization = None
    if text is not None and check_body is not None:
        check_body(json.loads(text))
    return build(verb, path, json_text=text, bearer=bearer, authorization=authorization)


def _segment(value: object, name: str) -> str:
    """An ID as one segment of a path. Any text can be one but these, which a server on the way
    could read as another path, or which no ID has:

    - an empty one, one with a control character, and one with half of a surrogate pair;
    - one with a ``.`` or ``..`` as a part (see ``has_dots``), as it is or decoded up to three times.

    The rule is the same in the Go and the TypeScript SDK. The errors name the ID and do not
    show it.
    """
    text = need(value, name)
    if any(unicodedata.category(ch) in ("Cc", "Cs") for ch in text):
        raise ValueError(f"{name} holds a character that cannot be sent")
    if has_dots(text, 3):
        raise ValueError(f"{name} must not have . or .. as a part of a path")
    return urllib.parse.quote(text, safe="")


def path_for(
    path: str,
    ids: Mapping[str, object],
    page: Mapping[str, object] | None = None,
    filters: Mapping[str, object] | None = None,
) -> str:
    """The path of a route with the IDs in place of each ``{name}``, in order, and as its query a page,
    whose values are numbers, and filters, whose values are texts."""
    filled = iter([_segment(value, name) for name, value in ids.items()])
    path = re.sub(r"\{\w+\}", lambda _: next(filled), path)
    query: dict[str, int | str] = {}
    for name, number in (page or {}).items():
        if number is None:
            continue
        if not isinstance(number, int) or isinstance(number, bool):
            raise TypeError(f"{name} must be a whole number")
        query[name] = number
    for name, text in (filters or {}).items():
        if text != "":  # which filters nothing
            _put_text(query, name, text)
    return f"{path}?{urllib.parse.urlencode(query)}" if query else path


def group_body(name: str | None, description: str | None) -> dict[str, Any]:
    """The members of a group that are given. An empty description is a given one; an empty name is refused."""
    body: dict[str, Any] = {}
    if name is not None:
        body["name"] = need(name, "name")
    _put_text(body, "description", description)
    return body


def invitation_sending(expires_in_seconds: int | None, send_email: bool | None) -> dict[str, Any]:
    """The members of a resend that are given; a create has them too."""
    body: dict[str, Any] = {}
    _put_number(body, "expires_in_seconds", expires_in_seconds)
    _put_flag(body, "send_email", send_email)
    return body


def invitation_body(
    email: str,
    *,
    name: str | None,
    role_ids: Sequence[str] | None,
    group_ids: Sequence[str] | None,
    fields: Mapping[str, FieldValue | None] | None,
    expires_in_seconds: int | None,
    send_email: bool | None,
) -> dict[str, Any]:
    """The members of a new invitation that are given."""
    body: dict[str, Any] = {"email": need(email, "email")}
    _put_text(body, "name", name)
    _put_texts(body, "role_ids", role_ids)
    _put_texts(body, "group_ids", group_ids)
    _put_fields(body, fields)
    return {**body, **invitation_sending(expires_in_seconds, send_email)}


# -- answers --------------------------------------------------------------


def read_register(response: Response) -> User:
    return to_user(read(response))


def read_login(response: Response, now: float) -> Tokens:
    return to_tokens(read(response), now)


def read_login_mfa(response: Response, now: float) -> Tokens:
    return to_tokens(read(response), now)


def read_enroll(response: Response) -> TotpSetup:
    raw = _object(read(response), "the setup")
    return TotpSetup(
        secret=_text(raw, "secret"),
        otpauth_uri=_text(raw, "otpauth_uri"),
        expires_in=_count(raw, "expires_in"),
        raw=raw,
    )


def read_refresh(response: Response, now: float) -> Tokens:
    answer = read(response)
    # Anything that is not Chabi's envelope has raised above, or has no data object.
    if response.status != 200 or not isinstance(answer, dict):
        return to_tokens(answer, now)
    # Chabi's own success: the refresh token is used up, whether the answer can be used or not.
    try:
        return to_tokens(answer, now)
    except ChabiUnavailableError as error:
        message = error.message
    # Raised outside the except block, which would keep the first error on this one.
    raise SpentRefreshError("invalid_response", message)


def ends_session(error: object) -> bool:
    """Whether a refresh that raised this has left nothing to go on with."""
    if isinstance(error, ChabiApiError):
        return error.code in SESSION_ENDING_CODES
    return isinstance(error, SpentRefreshError)


def read_logout(response: Response) -> None:
    read(response)


def read_introspect(response: Response) -> Introspection:
    return to_introspection(read(response))


def read_profile(response: Response) -> Profile:
    return to_profile(read(response))


def read_sign_up_fields(response: Response) -> list[SignUpField]:
    return _list(read(response), "the list of fields", to_sign_up_field)


def read_authorize(response: Response, state: str, issuer: str) -> Authorization:
    """The authorization, when it answers the request that ``state`` was sent with.

    An answer with another ``state``, or from another issuer, is not the answer to this
    request, and its code must not be exchanged: it is refused as ``invalid_response``.
    """
    answer = to_authorization(read(response))
    if not same_string(answer.state, state):
        raise ChabiUnavailableError(
            "invalid_response", "the state of the authorization is not the state of the request"
        )
    if not same_string(answer.iss, issuer):
        raise ChabiUnavailableError("invalid_response", "the authorization is from another issuer")
    return answer


def read_exchange_code(response: Response, now: float) -> Tokens:
    return to_tokens(read(response, plain=True), now)


def read_client_credentials(response: Response, now: float) -> Tokens:
    return to_tokens(read(response, plain=True), now)


def with_authorization(tokens: Tokens, authorization: Authorization) -> Tokens:
    """The tokens of a code, with what only its authorization says.

    Chabi names the device, and the recovery codes of a finished MFA setup, in the
    authorization answer and not in the token answer. It shows the token of a new device and
    the codes only once: without this they would be lost.
    """
    return replace(
        tokens,
        device=authorization.device if tokens.device is None else tokens.device,
        recovery_codes=tokens.recovery_codes or authorization.recovery_codes,
    )


def read_request(response: Response) -> Any:
    return read(response)


def read_nothing(response: Response) -> None:
    read(response)


def read_group(response: Response) -> Group:
    return to_group(read(response))


def read_groups(response: Response) -> list[Group]:
    return _list(read(response), "the list of groups", to_group)


def read_roles(response: Response) -> list[Role]:
    return _list(read(response), "the list of roles", to_role)


def read_members(response: Response) -> list[User]:
    return _list(read(response), "the list of members", to_user)


def read_inspect_invitation(response: Response) -> InvitationInfo:
    raw = _object(read(response), "the invitation")
    return InvitationInfo(
        tenant_name=_text(raw, "tenant_name"),
        email=_text(raw, "email"),
        name=_optional_text(raw, "name") or "",
        expires_at=_text(raw, "expires_at"),
        raw=raw,
    )


def read_accept_invitation(response: Response) -> User:
    return to_user(read(response))


def read_invitation(response: Response) -> Invitation:
    return to_invitation(read(response))


def read_invitations(response: Response) -> list[Invitation]:
    return _list(read(response), "the list of invitations", to_invitation)


def read_sent_invitation(response: Response) -> SentInvitation:
    raw = _object(read(response), "the sent invitation")
    return SentInvitation(
        invitation=to_invitation(raw.get("invitation")), token=_optional_text(raw, "token"), raw=raw
    )


# -- from an answer to a result -------------------------------------------


def _invalid(member: str) -> ChabiUnavailableError:
    return ChabiUnavailableError(
        "invalid_response",
        f"the answer is not the documented shape: {member} is missing or of the wrong type",
    )


def _object(value: Any, what: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        raise _invalid(what)
    return value


def _text(raw: Mapping[str, Any], name: str) -> str:
    """A member that has to be there: a string that is not empty."""
    value = raw.get(name)
    if not isinstance(value, str) or not value:
        raise _invalid(name)
    return value


def _optional_text(raw: Mapping[str, Any], name: str) -> str | None:
    """A member that may be absent, null or empty, and is a string when it is there."""
    value = raw.get(name)
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise _invalid(name)
    return value


def _optional_count(raw: Mapping[str, Any], name: str) -> int | None:
    value = raw.get(name)
    if value is None:
        return None
    # A bool is an int to Python, and not to JSON.
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= _MAX_COUNT:
        raise _invalid(name)
    return value


def _count(raw: Mapping[str, Any], name: str) -> int:
    value = _optional_count(raw, name)
    if value is None:
        raise _invalid(name)
    return value


def _texts(raw: Mapping[str, Any], name: str) -> tuple[str, ...]:
    """A list of strings; absent or null is the empty one."""
    value = raw.get(name)
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise _invalid(name)
    return tuple(value)


def _given_texts(raw: Mapping[str, Any], name: str) -> tuple[str, ...]:
    """A list of strings that has to be there: an absent one shown as empty would mislead."""
    if raw.get(name) is None:
        raise _invalid(name)
    return _texts(raw, name)


def _flag(raw: Mapping[str, Any], name: str) -> bool:
    value = raw.get(name)
    if not isinstance(value, bool):
        raise _invalid(name)
    return value


def _fields(raw: Mapping[str, Any]) -> dict[str, FieldValue]:
    values = field_values(raw.get("fields"))
    if values is None:
        raise _invalid("fields")
    return values


def _device(raw: Mapping[str, Any]) -> DeviceGrant | None:
    if raw.get("device") is None:
        return None
    device = _object(raw["device"], "device")
    return DeviceGrant(id=_text(device, "id"), token=_optional_text(device, "token"))


def to_user(answer: Any) -> User:
    raw = _object(answer, "the user")
    return User(
        id=_text(raw, "id"),
        email=_text(raw, "email"),
        name=_optional_text(raw, "name") or "",
        email_verified=raw.get("email_verified") is True,
        fields=_fields(raw),
        raw=raw,
    )


def _list(answer: Any, what: str, one: Callable[[Any], _T]) -> list[_T]:
    if not isinstance(answer, list):
        raise _invalid(what)
    return [one(entry) for entry in answer]


def to_group(answer: Any) -> Group:
    raw = _object(answer, "the group")
    return Group(
        id=_text(raw, "id"),
        tenant_id=_text(raw, "tenant_id"),
        name=_text(raw, "name"),
        description=_optional_text(raw, "description") or "",
        created_at=_text(raw, "created_at"),
        updated_at=_text(raw, "updated_at"),
        raw=raw,
    )


def to_role(answer: Any) -> Role:
    raw = _object(answer, "the role")
    return Role(
        id=_text(raw, "id"),
        tenant_id=_text(raw, "tenant_id"),
        name=_text(raw, "name"),
        description=_optional_text(raw, "description") or "",
        permissions=_texts(raw, "permissions"),
        created_at=_text(raw, "created_at"),
        updated_at=_text(raw, "updated_at"),
        raw=raw,
    )


def to_invitation(answer: Any) -> Invitation:
    raw = _object(answer, "the invitation")
    return Invitation(
        id=_text(raw, "id"),
        tenant_id=_text(raw, "tenant_id"),
        email=_text(raw, "email"),
        name=_optional_text(raw, "name") or "",
        status=_text(raw, "status"),
        role_ids=_given_texts(raw, "role_ids"),
        group_ids=_given_texts(raw, "group_ids"),
        invited_by_type=_text(raw, "invited_by_type"),
        invited_by=_optional_text(raw, "invited_by") or "",
        mailed=_flag(raw, "mailed"),
        user_id=_optional_text(raw, "user_id"),
        expires_at=_text(raw, "expires_at"),
        created_at=_text(raw, "created_at"),
        updated_at=_text(raw, "updated_at"),
        closed_at=_optional_text(raw, "closed_at"),
        fields=_fields(raw),
        raw=raw,
    )


def to_sign_up_field(answer: Any) -> SignUpField:
    raw = _object(answer, "the field")
    return SignUpField(
        name=_text(raw, "name"),
        label=_text(raw, "label"),
        type=_text(raw, "type"),
        options=_texts(raw, "options"),
        max_length=_count(raw, "max_length"),
        required_at_sign_up=_flag(raw, "required_at_sign_up"),
        raw=raw,
    )


def to_profile(answer: Any) -> Profile:
    user = to_user(answer)
    return Profile(
        id=user.id,
        email=user.email,
        name=user.name,
        email_verified=user.email_verified,
        fields=user.fields,
        raw=user.raw,
        roles=_texts(user.raw, "roles"),
        permissions=_texts(user.raw, "permissions"),
    )


def to_tokens(answer: Any, now: float) -> Tokens:
    """``now`` is the client's clock, in seconds since the epoch, when the answer arrived."""
    raw = _object(answer, "the tokens")
    access_token = _text(raw, "access_token")
    expires_in = _count(raw, "expires_in")
    # Every caller sends the access token as a bearer token: one of another kind is not one.
    if (_optional_text(raw, "token_type") or "bearer").lower() != "bearer":
        raise _invalid("token_type")
    return Tokens(
        access_token=access_token,
        token_type="Bearer",
        expires_in=expires_in,
        expires_at=now + expires_in,
        refresh_token=_optional_text(raw, "refresh_token"),
        refresh_expires_in=_optional_count(raw, "refresh_expires_in"),
        session_id=_optional_text(raw, "session_id"),
        scope=_optional_text(raw, "scope"),
        id_token=_optional_text(raw, "id_token"),
        device=_device(raw),
        user=None if raw.get("user") is None else to_user(raw["user"]),
        recovery_codes=_texts(raw, "recovery_codes"),
        raw=raw,
    )


def to_authorization(answer: Any) -> Authorization:
    raw = _object(answer, "the authorization")
    return Authorization(
        code=_text(raw, "code"),
        state=_text(raw, "state"),
        redirect_uri=_optional_text(raw, "redirect_uri") or "",
        redirect_to=_optional_text(raw, "redirect_to") or "",
        expires_in=_optional_count(raw, "expires_in") or 0,
        iss=_text(raw, "iss"),
        recovery_codes=_texts(raw, "recovery_codes"),
        device=_device(raw),
        raw=raw,
    )


def to_introspection(answer: Any) -> Introspection:
    raw = _object(answer, "the introspection")
    return Introspection(
        active=_flag(raw, "active"),
        sub=_optional_text(raw, "sub"),
        tid=_optional_text(raw, "tid"),
        client_id=_optional_text(raw, "client_id"),
        sid=_optional_text(raw, "sid"),
        email=_optional_text(raw, "email"),
        roles=_texts(raw, "roles"),
        permissions=_texts(raw, "permissions"),
        iss=_optional_text(raw, "iss"),
        exp=_optional_count(raw, "exp"),
        iat=_optional_count(raw, "iat"),
        raw=raw,
    )
