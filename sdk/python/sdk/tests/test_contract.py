"""The contract application's own security rule, which ``examples/verify.py`` does not check."""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from types import ModuleType
from unittest import mock

from tests.test_client import EMAIL, PASSWORD
from tests.test_confidential import SECRET, server_side

SERVER = pathlib.Path(__file__).resolve().parents[1] / "contract" / "server.py"


def application(environment: dict[str, str]) -> ModuleType:
    """``contract/server.py`` as it is when started with these settings."""
    spec = importlib.util.spec_from_file_location("contract_server", SERVER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    with mock.patch.dict(os.environ, environment):
        spec.loader.exec_module(module)
    return module


def get(url: str, token: str) -> tuple[int, object]:
    request = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(request, timeout=10) as answer:
            return answer.status, json.loads(answer.read())
    except urllib.error.HTTPError as error:
        with error:
            return error.code, json.loads(error.read())


class ContractTest(unittest.TestCase):
    def test_introspection_refuses_a_token_of_another_application(self) -> None:
        with server_side() as (fake, client):
            app = application(
                {
                    "CHABI_URL": fake.url,
                    "CHABI_ISSUER": fake.issuer,
                    "CHABI_CLIENT_ID": fake.client_id,
                    "CHABI_CLIENT_SECRET": SECRET,
                }
            )
            token = client.login(EMAIL, PASSWORD).access_token
            with mock.patch.object(app.Handler, "log_message", lambda *_: None):
                with ThreadingHTTPServer(("127.0.0.1", 0), app.Handler) as server:
                    threading.Thread(target=server.serve_forever, daemon=True).start()
                    try:
                        url = f"http://127.0.0.1:{server.server_address[1]}/me/live"
                        status, _ = get(url, token)
                        self.assertEqual(status, 200)
                        # Chabi's introspection compares the tenant only, so it calls the token
                        # active for every application of it: the application has to look.
                        with mock.patch.object(app, "CLIENT_ID", "app_of_another"):
                            status, answer = get(url, token)
                        self.assertEqual(status, 401)
                        assert isinstance(answer, dict)
                        self.assertEqual(answer["error"]["code"], "invalid_token")
                    finally:
                        server.shutdown()


if __name__ == "__main__":
    unittest.main()
