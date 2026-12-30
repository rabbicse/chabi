"""The blocking clients.

``PublicClient`` is for an application that runs on a user's device (a desktop app, a
command-line tool) and so cannot keep a secret. It names itself by its client ID alone,
and signs a user in with the authorization code flow and PKCE (the S256 method of
RFC 7636) or with the password route. ``ConfidentialClient`` is for one that runs on a
server and has a client secret.

New, not independently reviewed, not published yet.
"""

from __future__ import annotations

import time
from typing import Any, Callable, ContextManager, Mapping, Sequence

from . import _ops
from ._http import BaseUrl, Transport, UrllibTransport, exchange
from ._wire import Request, Response, add_headers
from .pkce import Pkce, create_pkce, random_token
from .session import Session, TokenStore
from .types import (
    Authorization,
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
)

__all__ = ["ConfidentialClient", "PublicClient"]


class ClientRules:
    """What every client is made with, blocking or ``asyncio``. No I/O."""

    def __init__(
        self, base_url: str, client_id: str, *, issuer: str | None, timeout: float, allow_insecure_http: bool
    ) -> None:
        self._client_id = _ops.need(client_id, "client_id")
        # Checked here, because an application can bring a transport of its own.
        base = BaseUrl(
            _ops.need(base_url, "base_url"), timeout=timeout, allow_insecure_http=allow_insecure_http
        )
        self._origin = base.origin
        # As Chabi and Verifier write it: without a trailing slash.
        self._issuer = (base_url if issuer is None else _ops.need(issuer, "issuer")).rstrip("/")
        self._timeout = timeout
        self._allow_insecure_http = allow_insecure_http

    @property
    def origin(self) -> str:
        """The scheme, host and port of ``base_url``."""
        return self._origin


class PublicRules(ClientRules):
    """A public application names itself by its client ID alone."""

    def _identify(self, body: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
        # The whole identification of a public application. No header, no secret.
        return {**body, "client_id": self._client_id}, None

    def _other(self, method: str, path: str, body: Any, bearer: str | None, identify: bool) -> Request:
        return _ops.build_request(
            self._identify if identify else None,
            method,
            path,
            body=body,
            bearer=bearer,
            check_body=_ops.refuse_client_secret,
        )


class ConfidentialRules(ClientRules):
    """A confidential application has a secret, which goes in the ``Authorization`` header and nowhere else."""

    def __init__(
        self,
        base_url: str,
        client_id: str,
        client_secret: str,
        *,
        issuer: str | None,
        timeout: float,
        allow_insecure_http: bool,
    ) -> None:
        super().__init__(
            base_url, client_id, issuer=issuer, timeout=timeout, allow_insecure_http=allow_insecure_http
        )
        _ops.basic_authorization(client_id, client_secret)  # refuses what cannot be sent
        self._base_url = base_url
        self.__client_secret = client_secret

    def __repr__(self) -> str:
        return f"{type(self).__name__}(base_url={self._base_url!r}, client_id={self._client_id!r})"

    def _identify(self, body: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
        return body, _ops.basic_authorization(self._client_id, self.__client_secret)

    def _other(self, method: str, path: str, body: Any, bearer: str | None, identify: bool) -> Request:
        _ops.refuse_secret_in_path(path, self.__client_secret)
        return _ops.build_request(
            self._identify if identify else None,
            method,
            path,
            body=body,
            bearer=bearer,
            check_body=lambda sent: _ops.refuse_own_secret(sent, self.__client_secret, bearer),
        )

    def _manage(
        self,
        route: tuple[str, str],
        bearer: str,
        ids: Mapping[str, object],
        body: Any = None,
        page: Mapping[str, object] | None = None,
        filters: Mapping[str, object] | None = None,
    ) -> Request:
        """A call of an administrator. Without a ``bearer`` it is refused, and not sent with the client secret."""
        method, path = route
        target = _ops.path_for(path, ids, page, filters)
        return self._other(method, target, body, _ops.need(bearer, "bearer"), False)

    def _made_for(self, request: Request, forwarded: Forwarded | None) -> Request:
        return add_headers(request, _ops.forwarded_headers(forwarded))


class PublicClient(PublicRules):
    """Talks to one Chabi as one public application.

    ``base_url`` is where Chabi is, such as ``https://id.example.com``; plain ``http`` is
    accepted only for a loopback host or with ``allow_insecure_http``. ``issuer`` is the
    ``iss`` Chabi answers with: by default ``base_url`` without trailing slashes.
    ``timeout``, in seconds, is for each wait on the socket and not for a whole call.
    ``transport`` sends the requests in place of ``urllib``. It gets each request with a
    path that it joins to its own base URL, and must not follow redirects. It must also raise
    when it did not get the whole answer (fewer bytes than ``Content-Length``, no last chunk):
    nothing here can tell that afterwards.

    It takes no client secret, and sends none.
    """

    def __init__(
        self,
        base_url: str,
        client_id: str,
        *,
        issuer: str | None = None,
        timeout: float = 10.0,
        allow_insecure_http: bool = False,
        transport: Transport | None = None,
    ) -> None:
        super().__init__(
            base_url, client_id, issuer=issuer, timeout=timeout, allow_insecure_http=allow_insecure_http
        )
        self._transport: Transport = (
            UrllibTransport(base_url, timeout=timeout, allow_insecure_http=allow_insecure_http)
            if transport is None
            else transport
        )

    def _send(self, request: Request) -> Response:
        return exchange(self._transport, request)

    def register(
        self,
        email: str,
        password: str,
        name: str | None = None,
        *,
        fields: Mapping[str, FieldValue | None] | None = None,
    ) -> User:
        """Makes an account.

        ``fields`` has values of custom fields by the name of the field, each a string, a whole
        number (``int``) or a ``bool``: see ``sign_up_fields``. A ``float`` is a ``TypeError``,
        also one that is whole; Chabi checks the rest (``validation_failed``, with the field in
        ``details``).
        """
        return _ops.read_register(self._send(_ops.build_register(self._identify, email, password, name, fields)))

    def inspect_invitation(self, token: str) -> InvitationInfo:
        """What an invitation is for, to greet the person with. It does not use the ``token`` up.

        The token is a secret from a link: keep it out of logs, and take it out of the address bar.
        A bad one is ``invalid_verification_token``, whatever is wrong with it: unknown, used,
        expired, revoked, replaced, or of another tenant than this application.
        """
        request = _ops.build_inspect_invitation(self._identify, token)
        return _ops.read_inspect_invitation(self._send(request))

    def accept_invitation(
        self,
        token: str,
        password: str,
        name: str | None = None,
        *,
        fields: Mapping[str, FieldValue | None] | None = None,
    ) -> User:
        """Makes the account of the person who is invited, also while the tenant has closed sign-up.

        It does not sign the user in: go on with a sign-in. ``name`` and ``fields`` are as in
        ``register``; without a ``name`` that of the invitation stays, an empty one clears it, and
        ``None`` for a value of ``fields`` removes the one the invitation gives.

        A bad token is ``invalid_verification_token``. ``email_taken``: the address has an account by
        now. ``invitation_in_progress``: another request is accepting this invitation.
        ``validation_failed`` does not use the token up. When the answer is lost, the account may
        have been made: try a sign-in with the password.
        """
        request = _ops.build_accept_invitation(self._identify, token, password, name, fields)
        return _ops.read_accept_invitation(self._send(request))

    def login(self, email: str, password: str, *, device_token: str | None = None) -> Tokens:
        """Signs a user in. Raises ``MfaRequiredError`` for a user with MFA: finish with ``login_mfa``.

        Raises ``MfaEnrollmentRequiredError`` when the tenant requires MFA and the user has none:
        see ``begin_mfa_enrollment``.
        """
        request = _ops.build_login(self._identify, email, password, device_token=device_token)
        return _ops.read_login(self._send(request), time.time())

    def login_mfa(
        self,
        mfa_token: str | None = None,
        mfa_code: str | None = None,
        *,
        enrollment_token: str | None = None,
        device_token: str | None = None,
        remember_device: bool | None = None,
    ) -> Tokens:
        """The second step of ``login``, and the last one of setting up MFA.

        Give the ``mfa_token`` of an ``MfaRequiredError``, or, after ``begin_mfa_enrollment``,
        the ``enrollment_token``; with the code in ``mfa_code``. After an enrollment the result
        has the ``recovery_codes``: show them to the user, they are not given again.

        After a wrong code (``invalid_mfa_code``) the same ``mfa_token`` can be tried again
        with another code. An accepted code spends both: when the call fails after that,
        for example because the answer was lost, start again with ``login``.
        """
        request = _ops.build_login_mfa(
            self._identify,
            mfa_token,
            mfa_code,
            enrollment_token=enrollment_token,
            device_token=device_token,
            remember_device=remember_device,
        )
        return _ops.read_login_mfa(self._send(request), time.time())

    def begin_mfa_enrollment(self, enrollment_token: str) -> TotpSetup:
        """Starts setting up MFA for the user of an ``MfaEnrollmentRequiredError``.

        Show ``otpauth_uri`` to the user as a QR code, then finish with the same
        ``enrollment_token`` and the app's first code, in ``login_mfa``, ``authorize`` or
        ``sign_in_with_pkce``. That answer has the ``recovery_codes``, shown this once. Calling
        this again replaces the secret that waits.
        """
        request = _ops.build_enroll(self._identify, enrollment_token)
        return _ops.read_enroll(self._send(request))

    def refresh(self, refresh_token: str) -> Tokens:
        """Uses a refresh token, once: the answer holds the next one.

        A second use of the same token ends the session, so this call is never repeated by
        itself, and an application must not repeat it either.
        """
        request = _ops.build_refresh(self._identify, refresh_token)
        return _ops.read_refresh(self._send(request), time.time())

    def logout(self, refresh_token: str) -> None:
        """Ends the session of a refresh token."""
        _ops.read_logout(self._send(_ops.build_logout(self._identify, refresh_token)))

    def profile(self, access_token: str) -> Profile:
        """The user of an access token, with roles and permissions."""
        return _ops.read_profile(self._send(_ops.build_profile(access_token)))

    def update_profile(
        self,
        access_token: str,
        *,
        name: str | None = None,
        fields: Mapping[str, FieldValue | None] | None = None,
    ) -> Profile:
        """Changes the display name and the custom fields of the user of an access token.

        What is not given stays as it is. ``None`` for a value of ``fields`` removes it. A user
        can set the fields whose ``edit`` is ``user``: any other name is refused as one that
        does not exist. The result is the profile after the update.
        """
        request = _ops.build_update_profile(access_token, name, fields)
        return _ops.read_profile(self._send(request))

    def sign_up_fields(self) -> list[SignUpField]:
        """The custom fields that users fill in themselves, the oldest first: what a sign-up form asks for."""
        return _ops.read_sign_up_fields(self._send(_ops.build_sign_up_fields(self._identify)))

    def authorize(
        self,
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
    ) -> Authorization:
        """Asks for an authorization code, to be used with ``exchange_code``.

        Give either ``email`` and ``password``; or, after an ``MfaRequiredError``, ``mfa_token``
        and ``mfa_code``; or, after ``begin_mfa_enrollment``, ``enrollment_token`` and
        ``mfa_code`` (the answer then has the ``recovery_codes``); anything else is a
        ``ValueError``. The ``state`` is made here, and an answer that does not repeat it, or
        that names another issuer, is refused as ``invalid_response``.
        """
        state = random_token()
        request = _ops.build_authorize(
            self._client_id,
            state,
            redirect_uri,
            pkce,
            email=email,
            password=password,
            mfa_token=mfa_token,
            mfa_code=mfa_code,
            enrollment_token=enrollment_token,
            scope=scope,
            nonce=nonce,
            device_token=device_token,
            remember_device=remember_device,
        )
        return _ops.read_authorize(self._send(request), state, self._issuer)

    def exchange_code(self, code: str, redirect_uri: str, verifier: str) -> Tokens:
        """Exchanges an authorization code, once, for tokens.

        ``verifier`` is the one whose challenge went with ``authorize``. An ``id_token`` in
        the answer is not verified here, nor is its ``nonce`` compared.
        """
        request = _ops.build_exchange_code(self._identify, code, redirect_uri, verifier)
        return _ops.read_exchange_code(self._send(request), time.time())

    def sign_in_with_pkce(
        self,
        redirect_uri: str,
        *,
        email: str | None = None,
        password: str | None = None,
        mfa_token: str | None = None,
        mfa_code: str | None = None,
        enrollment_token: str | None = None,
        scope: str | None = None,
        device_token: str | None = None,
        remember_device: bool | None = None,
    ) -> Tokens:
        """``authorize`` and ``exchange_code`` in one call, with a fresh PKCE pair that never leaves it.

        Raises ``MfaRequiredError`` for a user with MFA: call it again with ``mfa_token`` and
        ``mfa_code`` in place of ``email`` and ``password``. After a wrong code
        (``invalid_mfa_code``) the same ``mfa_token`` can be tried again; an accepted one
        spends it, so a failure after that, for example in the exchange, means starting
        again with the email and the password.

        After ``begin_mfa_enrollment``, give ``enrollment_token`` and ``mfa_code`` instead; the
        result then has the ``recovery_codes``. A failure in the exchange loses them: MFA is on
        by then, so the user signs in with a code and makes new ones. To keep them whatever the
        exchange does, call ``authorize`` and ``exchange_code`` yourself.

        With ``openid`` in ``scope`` the result has an ``id_token``. It is not verified, and
        no ``nonce`` is sent; use ``authorize`` and ``exchange_code`` to send one.
        """
        pkce = create_pkce()
        authorization = self.authorize(
            redirect_uri,
            pkce,
            email=email,
            password=password,
            mfa_token=mfa_token,
            mfa_code=mfa_code,
            enrollment_token=enrollment_token,
            scope=scope,
            device_token=device_token,
            remember_device=remember_device,
        )
        tokens = self.exchange_code(authorization.code, redirect_uri, pkce.verifier)
        return _ops.with_authorization(tokens, authorization)

    def request(
        self,
        method: str,
        path: str,
        *,
        body: Any = None,
        bearer: str | None = None,
        identify: bool = True,
    ) -> Any:
        """Any other route that answers in Chabi's envelope, with the same errors.

        ``path`` starts with ``/`` and stays under the base URL. ``body`` is sent as JSON.
        With ``bearer`` the call is the user's and the body goes as it is. Without it, a
        JSON object gets this application's ``client_id``; pass ``identify=False`` for a
        route that takes none (Chabi refuses a member it does not know). A body with a
        client secret is a ``ValueError``. Returns the ``data`` of the answer as received.
        """
        return _ops.read_request(self._send(self._other(method, path, body, bearer, identify)))

    def session(
        self,
        *,
        store: TokenStore | None = None,
        refresh_skew: float = 30.0,
        allowed_origins: Sequence[str] | None = None,
        lock: ContextManager[Any] | None = None,
        now: Callable[[], float] = time.time,
    ) -> Session:
        """A session that refreshes and signs out through this client.

        Make one and keep it for as long as the user is signed in; see ``Session`` for the
        arguments. Its ``fetch`` sends the access token to this client's origin only, or to
        ``allowed_origins`` when they are given: list ``origin`` too if it is one of them.
        It has this client's ``timeout``, and uses ``urllib`` also when the client has a
        transport of its own.
        """
        return Session(
            self,
            store=store,
            refresh_skew=refresh_skew,
            allowed_origins=(self.origin,) if allowed_origins is None else allowed_origins,
            lock=lock,
            timeout=self._timeout,
            allow_insecure_http=self._allow_insecure_http,
            now=now,
        )


class ConfidentialClient(ConfidentialRules):
    """Talks to one Chabi as one confidential application: one that runs on a server.

    One is enough for the whole server, from any thread: it keeps nothing about a user. The
    options are those of ``PublicClient``, and ``client_secret``: take it from the server's
    configuration, never from code. The program that has it must not leave the server.

    The client ID and the secret go as HTTP Basic with every call but ``profile``, ``update_profile``,
    ``authorize`` and an administrator's. With ``request`` they go only with a POST, not with
    ``bearer`` or ``identify=False``, and never to ``/api/v1/oauth/authorize``.
    The secret goes nowhere else, and ``repr()`` does not show it; ``vars()`` does, as of
    any Python object.

    The methods for groups are an administrator's, and so are those that make, read, resend and
    revoke invitations. ``bearer`` is the access token of one, or
    Chabi's root key: whoever has either controls the tenant, or all of Chabi, so it stays on
    the server too. They give the ``data`` of an answer only, without its ``ETag``.

    ``forwarded`` names the user a call is made for: see ``Forwarded``. A value that cannot
    be passed on is a ``ValueError``. Without it Chabi sees this server's address, and the
    SDK's name as the user agent.
    """

    def __init__(
        self,
        base_url: str,
        client_id: str,
        client_secret: str,
        *,
        issuer: str | None = None,
        timeout: float = 10.0,
        allow_insecure_http: bool = False,
        transport: Transport | None = None,
    ) -> None:
        super().__init__(
            base_url,
            client_id,
            client_secret,
            issuer=issuer,
            timeout=timeout,
            allow_insecure_http=allow_insecure_http,
        )
        self._transport: Transport = (
            UrllibTransport(base_url, timeout=timeout, allow_insecure_http=allow_insecure_http)
            if transport is None
            else transport
        )

    def _send(self, request: Request, forwarded: Forwarded | None = None) -> Response:
        return exchange(self._transport, self._made_for(request, forwarded))

    def register(
        self,
        email: str,
        password: str,
        name: str | None = None,
        *,
        fields: Mapping[str, FieldValue | None] | None = None,
        forwarded: Forwarded | None = None,
    ) -> User:
        """Makes an account.

        ``fields`` has values of custom fields by the name of the field, each a string, a whole
        number (``int``) or a ``bool``: see ``sign_up_fields``. A ``float`` is a ``TypeError``,
        also one that is whole; Chabi checks the rest (``validation_failed``, with the field in
        ``details``).
        """
        request = _ops.build_register(self._identify, email, password, name, fields)
        return _ops.read_register(self._send(request, forwarded))

    def inspect_invitation(self, token: str, *, forwarded: Forwarded | None = None) -> InvitationInfo:
        """What an invitation is for, to greet the person with. It does not use the ``token`` up.

        The token is a secret from a link: keep it out of logs, and take it out of the address bar.
        A bad one is ``invalid_verification_token``, whatever is wrong with it: unknown, used,
        expired, revoked, replaced, or of another tenant than this application.
        """
        request = _ops.build_inspect_invitation(self._identify, token)
        return _ops.read_inspect_invitation(self._send(request, forwarded))

    def accept_invitation(
        self,
        token: str,
        password: str,
        name: str | None = None,
        *,
        fields: Mapping[str, FieldValue | None] | None = None,
        forwarded: Forwarded | None = None,
    ) -> User:
        """Makes the account of the person who is invited, also while the tenant has closed sign-up.

        It does not sign the user in: go on with a sign-in. ``name`` and ``fields`` are as in
        ``register``; without a ``name`` that of the invitation stays, an empty one clears it, and
        ``None`` for a value of ``fields`` removes the one the invitation gives.

        A bad token is ``invalid_verification_token``. ``email_taken``: the address has an account by
        now. ``invitation_in_progress``: another request is accepting this invitation.
        ``validation_failed`` does not use the token up. When the answer is lost, the account may
        have been made: try a sign-in with the password.
        """
        request = _ops.build_accept_invitation(self._identify, token, password, name, fields)
        return _ops.read_accept_invitation(self._send(request, forwarded))

    def login(
        self,
        email: str,
        password: str,
        *,
        device_token: str | None = None,
        forwarded: Forwarded | None = None,
    ) -> Tokens:
        """Signs a user in. Raises ``MfaRequiredError`` for a user with MFA: finish with ``login_mfa``.

        Raises ``MfaEnrollmentRequiredError`` when the tenant requires MFA and the user has none:
        see ``begin_mfa_enrollment``.
        """
        request = _ops.build_login(self._identify, email, password, device_token=device_token)
        return _ops.read_login(self._send(request, forwarded), time.time())

    def login_mfa(
        self,
        mfa_token: str | None = None,
        mfa_code: str | None = None,
        *,
        enrollment_token: str | None = None,
        device_token: str | None = None,
        remember_device: bool | None = None,
        forwarded: Forwarded | None = None,
    ) -> Tokens:
        """The second step of ``login``, and the last one of setting up MFA.

        Give the ``mfa_token`` of an ``MfaRequiredError``, or, after ``begin_mfa_enrollment``,
        the ``enrollment_token``; with the code in ``mfa_code``. After an enrollment the result
        has the ``recovery_codes``: show them to the user, they are not given again.

        After a wrong code (``invalid_mfa_code``) the same ``mfa_token`` can be tried again
        with another code. An accepted code spends both.
        """
        request = _ops.build_login_mfa(
            self._identify,
            mfa_token,
            mfa_code,
            enrollment_token=enrollment_token,
            device_token=device_token,
            remember_device=remember_device,
        )
        return _ops.read_login_mfa(self._send(request, forwarded), time.time())

    def begin_mfa_enrollment(
        self, enrollment_token: str, *, forwarded: Forwarded | None = None
    ) -> TotpSetup:
        """Starts setting up MFA for the user of an ``MfaEnrollmentRequiredError``.

        Show ``otpauth_uri`` to the user as a QR code, then finish with the same
        ``enrollment_token`` and the app's first code, in ``login_mfa``, ``authorize`` or
        ``sign_in_with_pkce``. That answer has the ``recovery_codes``, shown this once. Calling
        this again replaces the secret that waits.
        """
        request = _ops.build_enroll(self._identify, enrollment_token)
        return _ops.read_enroll(self._send(request, forwarded))

    def refresh(self, refresh_token: str, *, forwarded: Forwarded | None = None) -> Tokens:
        """Uses a refresh token, once: the answer holds the next one.

        A second use of the same token ends the session, so this call is never repeated by
        itself, and an application must not repeat it either.
        """
        request = _ops.build_refresh(self._identify, refresh_token)
        return _ops.read_refresh(self._send(request, forwarded), time.time())

    def logout(self, refresh_token: str, *, forwarded: Forwarded | None = None) -> None:
        """Ends the session of a refresh token."""
        _ops.read_logout(self._send(_ops.build_logout(self._identify, refresh_token), forwarded))

    def profile(self, access_token: str, *, forwarded: Forwarded | None = None) -> Profile:
        """The user of an access token, with roles and permissions."""
        return _ops.read_profile(self._send(_ops.build_profile(access_token), forwarded))

    def update_profile(
        self,
        access_token: str,
        *,
        name: str | None = None,
        fields: Mapping[str, FieldValue | None] | None = None,
        forwarded: Forwarded | None = None,
    ) -> Profile:
        """Changes the display name and the custom fields of the user of an access token.

        What is not given stays as it is. ``None`` for a value of ``fields`` removes it. A user
        can set the fields whose ``edit`` is ``user``: any other name is refused as one that
        does not exist. The result is the profile after the update.
        """
        request = _ops.build_update_profile(access_token, name, fields)
        return _ops.read_profile(self._send(request, forwarded))

    def sign_up_fields(self, *, forwarded: Forwarded | None = None) -> list[SignUpField]:
        """The custom fields that users fill in themselves, the oldest first: what a sign-up form asks for."""
        return _ops.read_sign_up_fields(self._send(_ops.build_sign_up_fields(self._identify), forwarded))

    def authorize(
        self,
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
        forwarded: Forwarded | None = None,
    ) -> Authorization:
        """Asks for an authorization code, to be used with ``exchange_code``.

        As ``PublicClient.authorize``. Chabi reads the client ID from the body here, and no
        secret, so none is sent: ``exchange_code`` sends it.
        """
        state = random_token()
        request = _ops.build_authorize(
            self._client_id,
            state,
            redirect_uri,
            pkce,
            email=email,
            password=password,
            mfa_token=mfa_token,
            mfa_code=mfa_code,
            enrollment_token=enrollment_token,
            scope=scope,
            nonce=nonce,
            device_token=device_token,
            remember_device=remember_device,
        )
        return _ops.read_authorize(self._send(request, forwarded), state, self._issuer)

    def exchange_code(
        self, code: str, redirect_uri: str, verifier: str, *, forwarded: Forwarded | None = None
    ) -> Tokens:
        """Exchanges an authorization code, once, for tokens.

        ``verifier`` is the one whose challenge went with ``authorize``. An ``id_token`` in
        the answer is not verified here, nor is its ``nonce`` compared.
        """
        request = _ops.build_exchange_code(self._identify, code, redirect_uri, verifier)
        return _ops.read_exchange_code(self._send(request, forwarded), time.time())

    def sign_in_with_pkce(
        self,
        redirect_uri: str,
        *,
        email: str | None = None,
        password: str | None = None,
        mfa_token: str | None = None,
        mfa_code: str | None = None,
        enrollment_token: str | None = None,
        scope: str | None = None,
        device_token: str | None = None,
        remember_device: bool | None = None,
        forwarded: Forwarded | None = None,
    ) -> Tokens:
        """``authorize`` and ``exchange_code`` in one call, with a fresh PKCE pair that never leaves it.

        As ``PublicClient.sign_in_with_pkce``. The secret goes with the exchange only.
        """
        pkce = create_pkce()
        authorization = self.authorize(
            redirect_uri,
            pkce,
            email=email,
            password=password,
            mfa_token=mfa_token,
            mfa_code=mfa_code,
            enrollment_token=enrollment_token,
            scope=scope,
            device_token=device_token,
            remember_device=remember_device,
            forwarded=forwarded,
        )
        tokens = self.exchange_code(authorization.code, redirect_uri, pkce.verifier, forwarded=forwarded)
        return _ops.with_authorization(tokens, authorization)

    def introspect(self, token: str) -> Introspection:
        """What Chabi says about an access token now, also after a sign-out or a change of roles.

        A token that is not good for anything is an answer with ``active`` false, not an error.

        Chabi answers for the tokens of every application of this one's tenant. ``active``
        alone does not say that the token was made for this application: compare
        ``client_id``.
        """
        return _ops.read_introspect(self._send(_ops.build_introspect(self._identify, token)))

    def client_credentials(self) -> Tokens:
        """An access token of the application itself: no user and no refresh token.

        It carries roles and permissions only if a tenant administrator gave the application
        roles. The verifiers and the permission checks accept it when its audience is theirs,
        so a handler that needs a user must check for one: such a token has no ``sid`` and its
        ``sub`` equals the client ID.
        """
        request = _ops.build_client_credentials(self._identify)
        return _ops.read_client_credentials(self._send(request), time.time())

    def request(
        self,
        method: str,
        path: str,
        *,
        body: Any = None,
        bearer: str | None = None,
        identify: bool = True,
        forwarded: Forwarded | None = None,
    ) -> Any:
        """Any other route that answers in Chabi's envelope, with the same errors.

        ``path`` starts with ``/`` and stays under the base URL. ``body`` is sent as JSON, as
        it is. With ``bearer`` the call is the user's. Without it, a POST carries the client
        ID and the secret as HTTP Basic; a call with another method does not, because Chabi
        reads them from no such route. Pass ``identify=False`` for a POST route that reads
        none. ``/api/v1/oauth/authorize`` is one, and never gets them: it takes a
        ``client_id`` in the body.

        This client's secret in ``path``, also percent-encoded, is a ``ValueError``. So is a
        ``body`` with a value or a member name that is the secret (a longer string that
        contains it is not found), and without ``bearer`` one with a member
        ``client_secret``. Returns the ``data`` of the answer as received.
        """
        request = self._other(method, path, body, bearer, identify)
        return _ops.read_request(self._send(request, forwarded))

    # -- groups, for an administrator of the tenant --

    def create_group(
        self,
        bearer: str,
        tenant_id: str,
        name: str,
        description: str | None = None,
        *,
        forwarded: Forwarded | None = None,
    ) -> Group:
        """Makes a group.

        The name is unique in the tenant (``name_taken``). A tenant has at most 500 groups
        (``group_limit_reached``), and a description 500 bytes.
        """
        body = _ops.group_body(_ops.need(name, "name"), description)
        request = self._manage(_ops.CREATE_GROUP, bearer, {"tenant_id": tenant_id}, body)
        return _ops.read_group(self._send(request, forwarded))

    def list_groups(
        self,
        bearer: str,
        tenant_id: str,
        limit: int | None = None,
        offset: int | None = None,
        *,
        forwarded: Forwarded | None = None,
    ) -> list[Group]:
        """One page of the tenant's groups, the newest first.

        ``limit`` is 20 unless given, and at most 100. A page with fewer groups than its limit
        is the last one.
        """
        page = {"limit": limit, "offset": offset}
        request = self._manage(_ops.LIST_GROUPS, bearer, {"tenant_id": tenant_id}, page=page)
        return _ops.read_groups(self._send(request, forwarded))

    def get_group(
        self, bearer: str, tenant_id: str, group_id: str, *, forwarded: Forwarded | None = None
    ) -> Group:
        """A group, without its roles and members."""
        request = self._manage(_ops.GET_GROUP, bearer, {"tenant_id": tenant_id, "group_id": group_id})
        return _ops.read_group(self._send(request, forwarded))

    def update_group(
        self,
        bearer: str,
        tenant_id: str,
        group_id: str,
        *,
        name: str | None = None,
        description: str | None = None,
        forwarded: Forwarded | None = None,
    ) -> Group:
        """Changes what is given; ``None`` keeps a value, and an empty ``description`` clears it.
        An empty ``name`` is refused.

        The roles and members stay. It overwrites what somebody else changed since the group
        was read.
        """
        ids = {"tenant_id": tenant_id, "group_id": group_id}
        request = self._manage(_ops.UPDATE_GROUP, bearer, ids, _ops.group_body(name, description))
        return _ops.read_group(self._send(request, forwarded))

    def delete_group(
        self, bearer: str, tenant_id: str, group_id: str, *, forwarded: Forwarded | None = None
    ) -> None:
        """Deletes a group. Its members stay users, and lose the roles they had only through it."""
        request = self._manage(_ops.DELETE_GROUP, bearer, {"tenant_id": tenant_id, "group_id": group_id})
        _ops.read_nothing(self._send(request, forwarded))

    def list_group_roles(
        self, bearer: str, tenant_id: str, group_id: str, *, forwarded: Forwarded | None = None
    ) -> list[Role]:
        """All roles of a group, sorted by name. There are at most 50."""
        request = self._manage(_ops.LIST_GROUP_ROLES, bearer, {"tenant_id": tenant_id, "group_id": group_id})
        return _ops.read_roles(self._send(request, forwarded))

    def assign_group_role(
        self, bearer: str, tenant_id: str, group_id: str, role_id: str, *, forwarded: Forwarded | None = None
    ) -> None:
        """Gives a role to every member of a group, those who join later too. It can be repeated.

        A role with the permission ``chabi:admin`` makes all of them administrators of the
        tenant. A group has at most 50 roles (``group_role_limit_reached``).
        """
        ids = {"tenant_id": tenant_id, "group_id": group_id, "role_id": role_id}
        _ops.read_nothing(self._send(self._manage(_ops.ASSIGN_GROUP_ROLE, bearer, ids), forwarded))

    def unassign_group_role(
        self, bearer: str, tenant_id: str, group_id: str, role_id: str, *, forwarded: Forwarded | None = None
    ) -> None:
        """Takes a role from a group. A second time it is ``not_found``.

        A member keeps it who also has it directly or through another group, and access
        tokens that were issued keep it until they expire.
        """
        ids = {"tenant_id": tenant_id, "group_id": group_id, "role_id": role_id}
        _ops.read_nothing(self._send(self._manage(_ops.UNASSIGN_GROUP_ROLE, bearer, ids), forwarded))

    def list_group_members(
        self,
        bearer: str,
        tenant_id: str,
        group_id: str,
        limit: int | None = None,
        offset: int | None = None,
        *,
        forwarded: Forwarded | None = None,
    ) -> list[User]:
        """One page of the users in a group, the newest user first; as ``list_groups``."""
        ids = {"tenant_id": tenant_id, "group_id": group_id}
        request = self._manage(_ops.LIST_GROUP_MEMBERS, bearer, ids, page={"limit": limit, "offset": offset})
        return _ops.read_members(self._send(request, forwarded))

    def add_group_member(
        self, bearer: str, tenant_id: str, group_id: str, user_id: str, *, forwarded: Forwarded | None = None
    ) -> None:
        """Puts a user into a group, and so gives them all of its roles. It can be repeated.

        If one of the roles has the permission ``chabi:admin``, the user becomes an
        administrator of the tenant. A user is in at most 50 groups
        (``user_group_limit_reached``).
        """
        ids = {"tenant_id": tenant_id, "group_id": group_id, "user_id": user_id}
        _ops.read_nothing(self._send(self._manage(_ops.ADD_GROUP_MEMBER, bearer, ids), forwarded))

    def remove_group_member(
        self, bearer: str, tenant_id: str, group_id: str, user_id: str, *, forwarded: Forwarded | None = None
    ) -> None:
        """Takes a user out of a group, and with it the roles they had only through it.

        Access tokens that were issued keep them until they expire. A second time it is
        ``not_found``.
        """
        ids = {"tenant_id": tenant_id, "group_id": group_id, "user_id": user_id}
        _ops.read_nothing(self._send(self._manage(_ops.REMOVE_GROUP_MEMBER, bearer, ids), forwarded))

    def list_user_groups(
        self, bearer: str, tenant_id: str, user_id: str, *, forwarded: Forwarded | None = None
    ) -> list[Group]:
        """All groups a user is in, sorted by name. There are at most 50."""
        request = self._manage(_ops.LIST_USER_GROUPS, bearer, {"tenant_id": tenant_id, "user_id": user_id})
        return _ops.read_groups(self._send(request, forwarded))

    # -- invitations, for an administrator of the tenant --

    def create_invitation(
        self,
        bearer: str,
        tenant_id: str,
        email: str,
        *,
        name: str | None = None,
        role_ids: Sequence[str] | None = None,
        group_ids: Sequence[str] | None = None,
        fields: Mapping[str, FieldValue | None] | None = None,
        expires_in_seconds: int | None = None,
        send_email: bool | None = None,
        forwarded: Forwarded | None = None,
    ) -> SentInvitation:
        """Invites a person: new, not independently reviewed.

        Chabi mails the token to the address, unless ``send_email`` is ``False``: then the result has
        the ``token``, a secret to hand over yourself. The token works for ``expires_in_seconds``:
        from 3600 to 2592000, and 604800 (a week) unless given.

        The person gets the roles, the groups and the values of ``fields``, also of fields that only
        administrators see. A role with the permission ``chabi:admin`` makes them an administrator
        of the tenant, and such an invitation works only while the one who sent it last is an
        administrator; one sent with the root key always does.

        An open invitation for the same address is replaced, and its token stops working. So when an
        answer is lost, making the invitation again is safe, and mails again. ``email_taken``: the
        address has an account. ``invitation_in_progress``: the open invitation is being accepted.
        ``conflict``: others invited the same address at the same time.
        """
        body = _ops.invitation_body(
            email,
            name=name,
            role_ids=role_ids,
            group_ids=group_ids,
            fields=fields,
            expires_in_seconds=expires_in_seconds,
            send_email=send_email,
        )
        request = self._manage(_ops.CREATE_INVITATION, bearer, {"tenant_id": tenant_id}, body)
        return _ops.read_sent_invitation(self._send(request, forwarded))

    def list_invitations(
        self,
        bearer: str,
        tenant_id: str,
        limit: int | None = None,
        offset: int | None = None,
        *,
        status: str | None = None,
        forwarded: Forwarded | None = None,
    ) -> list[Invitation]:
        """One page of the invitations of the tenant, the newest first; as ``list_groups``.

        ``status`` is ``pending``, ``accepted``, ``revoked`` or ``expired``, and leaves the others out;
        an empty one is no filter.
        """
        page, filters = {"limit": limit, "offset": offset}, {"status": status}
        request = self._manage(
            _ops.LIST_INVITATIONS, bearer, {"tenant_id": tenant_id}, page=page, filters=filters
        )
        return _ops.read_invitations(self._send(request, forwarded))

    def get_invitation(
        self, bearer: str, tenant_id: str, invitation_id: str, *, forwarded: Forwarded | None = None
    ) -> Invitation:
        """An invitation, without its token."""
        ids = {"tenant_id": tenant_id, "invitation_id": invitation_id}
        return _ops.read_invitation(self._send(self._manage(_ops.GET_INVITATION, bearer, ids), forwarded))

    def resend_invitation(
        self,
        bearer: str,
        tenant_id: str,
        invitation_id: str,
        *,
        expires_in_seconds: int | None = None,
        send_email: bool | None = None,
        forwarded: Forwarded | None = None,
    ) -> SentInvitation:
        """Gives a pending or expired invitation a new token and a new lifetime; the old token stops working.

        ``expires_in_seconds``, ``send_email`` and the result are as in ``create_invitation``: what
        was given there does not count here. The values of the fields of an expired invitation are
        gone. The bearer becomes its sender: see ``create_invitation``.

        ``invitation_closed``: it was accepted or revoked. ``email_taken``: the address has an account
        by now. ``invitation_in_progress``: it is being accepted. ``conflict``: somebody else sent it
        again at the same time, and their token is the one that works.
        """
        ids = {"tenant_id": tenant_id, "invitation_id": invitation_id}
        body = _ops.invitation_sending(expires_in_seconds, send_email)
        request = self._manage(_ops.RESEND_INVITATION, bearer, ids, body)
        return _ops.read_sent_invitation(self._send(request, forwarded))

    def revoke_invitation(
        self, bearer: str, tenant_id: str, invitation_id: str, *, forwarded: Forwarded | None = None
    ) -> None:
        """Ends an invitation, also an expired one: its token stops working.

        ``invitation_closed``: it was accepted or revoked before. ``invitation_in_progress``: it is
        being accepted at this moment. ``conflict``: seldom, it changed at the same moment; try again.
        """
        ids = {"tenant_id": tenant_id, "invitation_id": invitation_id}
        _ops.read_nothing(self._send(self._manage(_ops.REVOKE_INVITATION, bearer, ids), forwarded))
