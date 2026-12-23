"""Settings (CONTRACT.md section 2.2)."""

import pytest

from app.config import ConfigError, load, read_dotenv

from .conftest import CLIENT_ID, CLIENT_SECRET, SECRET, env


def test_defaults():
    cfg = load(env(CHABI_URL="http://localhost:8080/", CHABI_ISSUER=""))
    assert cfg.chabi_url == "http://localhost:8080"
    assert cfg.chabi_issuer == "http://localhost:8080"
    assert cfg.access_token_alg == "RS512"
    assert cfg.transport == "rest"
    assert cfg.grpc_target == "127.0.0.1:9090"
    assert cfg.api_audiences == (CLIENT_ID,)
    assert cfg.app_origin == "http://localhost:3003"
    assert cfg.cookie_name == "chabi-nextjs-python"
    assert cfg.mfa_cookie_name == "chabi-nextjs-python-mfa"
    assert cfg.refresh_leeway == 30
    assert (cfg.listen_host, cfg.listen_port) == ("127.0.0.1", 9023)
    assert cfg.trust_proxy_headers is False


def test_https_origin_prefixes_cookie():
    cfg = load(env(APP_ORIGIN="https://notes.example.com"))
    assert cfg.secure
    assert cfg.cookie_name == "__Host-chabi-nextjs-python"
    assert cfg.mfa_cookie_name == "__Host-chabi-nextjs-python-mfa"


def test_audiences_trimmed():
    assert load(env(API_AUDIENCES=" a , ,b ")).api_audiences == ("a", "b")


@pytest.mark.parametrize(
    "key,value",
    [
        ("CHABI_ACCESS_TOKEN_ALG", "HS256"),
        ("CHABI_ACCESS_TOKEN_ALG", "rs512"),
        ("CHABI_TRANSPORT", "REST"),
        ("CHABI_TRANSPORT", "soap"),
        ("API_AUDIENCES", " , "),
        ("API_AUDIENCES", "a,*"),
        ("APP_ORIGIN", "http://localhost:3003/"),
        ("APP_ORIGIN", "http://localhost:3003/x"),
        ("APP_ORIGIN", "http://localhost:3003?x"),
        ("APP_ORIGIN", "http://localhost:3003#x"),
        ("APP_ORIGIN", "localhost:3003"),
        ("SESSION_COOKIE", "Bad"),
        ("SESSION_COOKIE", "a" * 41),
        ("SESSION_COOKIE", "a_b"),
        ("SESSION_REFRESH_LEEWAY_SECONDS", "3601"),
        ("SESSION_REFRESH_LEEWAY_SECONDS", "-1"),
        ("SESSION_REFRESH_LEEWAY_SECONDS", "x"),
        ("LISTEN_ADDR", "9023"),
        ("TRUST_PROXY_HEADERS", "yes"),
        ("CHABI_GRPC_TARGET", "grpc"),
        ("CHABI_GRPC_TARGET", "127.0.0.1:"),
        ("CHABI_GRPC_TARGET", ":9090"),
        ("CHABI_GRPC_TARGET", "127.0.0.1:99999"),
        ("CHABI_GRPC_TARGET", "host:9090/path"),
    ],
)
def test_invalid_values_stop_the_start(key, value):
    with pytest.raises(ConfigError) as e:
        load(env(**{key: value}))
    assert key in str(e.value)


@pytest.mark.parametrize("key", ["CHABI_CLIENT_ID", "CHABI_CLIENT_SECRET", "SESSION_SECRET"])
def test_required(key):
    e = env()
    del e[key]
    with pytest.raises(ConfigError) as err:
        load(e)
    assert key in str(err.value)
    for secret in (CLIENT_SECRET, SECRET):
        assert secret not in str(err.value)


def test_dotenv(tmp_path, monkeypatch):
    p = tmp_path / ".env"
    p.write_text("# c\nCHABI_CLIENT_ID=from-file\nexport CHABI_TRANSPORT='grpc'\n\nSESSION_SECRET=\"" + SECRET + '"\n')
    assert read_dotenv(p) == {"CHABI_CLIENT_ID": "from-file", "CHABI_TRANSPORT": "grpc", "SESSION_SECRET": SECRET}
    for k in list(__import__("os").environ):
        if k.startswith(("CHABI_", "SESSION_", "APP_", "API_", "LISTEN_", "TRUST_")):
            monkeypatch.delenv(k)
    monkeypatch.setenv("CHABI_CLIENT_SECRET", "s")
    monkeypatch.setenv("CHABI_TRANSPORT", "graphql")  # the environment wins
    cfg = load(dotenv=p)
    assert cfg.client_id == "from-file" and cfg.transport == "graphql"
