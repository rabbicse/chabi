"""Note rules (CONTRACT.md sections 5.13 to 5.16, 6 and 7) through /bff and /api."""

import pytest

from app.notes import valid_text

from .conftest import token_for


def bearer(stack, who, sub="user-1", email="ada@example.com"):
    return {"Authorization": "Bearer " + token_for(stack.clock, who, sub=sub, email=email)}


async def api_add(stack, who, text, sub="user-1", email="ada@example.com"):
    return await stack.http.post("/api/notes", json={"text": text}, headers=bearer(stack, who, sub, email))


async def test_reader_reads_but_cannot_write(stack):
    c = stack.session_cookie("reader")
    r = await stack.get("/bff/notes", c)
    assert r.status_code == 200 and r.json() == {"items": []}
    r = await stack.post("/bff/notes", {"text": "hi"}, cookie=c)
    assert r.status_code == 403 and r.json()["error"]["code"] == "forbidden"
    assert (await api_add(stack, "reader", "hi")).status_code == 403


async def test_no_role_cannot_read(stack):
    r = await stack.get("/bff/notes", stack.session_cookie("none"))
    assert r.status_code == 403 and r.json()["error"]["code"] == "forbidden"
    r = await stack.http.get("/api/notes", headers=bearer(stack, "none"))
    assert r.status_code == 403


async def test_writer_adds_and_deletes_own_only(stack):
    r = await stack.post("/bff/notes", {"text": "  Hello <b>\n"}, cookie=stack.session_cookie("writer"))
    assert r.status_code == 201
    mine = r.json()
    assert mine["text"] == "  Hello <b>\n" and mine["author"] == "ada@example.com"
    assert mine["can_delete"] is True and len(mine["id"]) == 16 and int(mine["id"], 16) >= 0
    assert mine["created_at"] == "2027-01-15T08:00:00Z"
    other = (await api_add(stack, "writer", "theirs", sub="user-2", email="bob@example.com")).json()
    items = (await stack.get("/bff/notes", stack.session_cookie("writer"))).json()["items"]
    assert [n["text"] for n in items] == ["theirs", "  Hello <b>\n"]  # newest first
    assert [n["can_delete"] for n in items] == [False, True]
    r = await stack.delete(f"/bff/notes/{other['id']}", cookie=stack.session_cookie("writer"))
    assert r.status_code == 403 and r.json()["error"]["code"] == "forbidden"
    r = await stack.delete(f"/bff/notes/{mine['id']}", cookie=stack.session_cookie("writer"))
    assert r.status_code == 204
    r = await stack.delete(f"/bff/notes/{mine['id']}", cookie=stack.session_cookie("writer"))
    assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"


async def test_editor_deletes_any(stack):
    other = (await api_add(stack, "writer", "theirs", sub="user-2", email="bob@example.com")).json()
    items = (await stack.get("/bff/notes", stack.session_cookie("editor"))).json()["items"]
    assert items[0]["can_delete"] is True
    r = await stack.http.delete(f"/api/notes/{other['id']}", headers=bearer(stack, "editor"))
    assert r.status_code == 204


async def test_reader_cannot_delete_even_own(stack):
    mine = (await api_add(stack, "writer", "x")).json()
    r = await stack.http.delete(f"/api/notes/{mine['id']}", headers=bearer(stack, "reader"))
    assert r.status_code == 403
    items = (await stack.http.get("/api/notes", headers=bearer(stack, "reader"))).json()["items"]
    assert items[0]["can_delete"] is False


async def test_reports_editor_only(stack):
    for sub, email in (("u1", "b@example.com"), ("u2", "a@example.com"), ("u2", "a@example.com"), ("u3", "c@example.com")):
        assert (await api_add(stack, "writer", "n", sub=sub, email=email)).status_code == 201
    r = await stack.get("/bff/reports", stack.session_cookie("writer"))
    assert r.status_code == 403
    r = await stack.get("/bff/reports", stack.session_cookie("editor"))
    assert r.json() == {
        "notes": 4,
        "authors": [
            {"email": "a@example.com", "count": 2},
            {"email": "b@example.com", "count": 1},
            {"email": "c@example.com", "count": 1},
        ],
    }
    assert (await stack.http.get("/api/reports", headers=bearer(stack, "editor"))).status_code == 200
    assert (await stack.http.get("/api/reports", headers=bearer(stack, "writer"))).status_code == 403


@pytest.mark.parametrize(
    "text,ok",
    [
        ("a", True),
        ("x" * 500, True),
        ("😀" * 500, True),
        ("line\nline", True),
        ("", False),
        (" ", False),
        (" \n \n", False),
        ("x" * 501, False),
        ("tab\there", False),
        ("cr\r", False),
        ("nul\x00", False),
        ("del\x7f", False),
        ("bad�", False),
        ("lone\ud800", False),
        (5, False),
        (None, False),
    ],
)
def test_text_rules(text, ok):
    assert valid_text(text) is ok


async def test_invalid_text_answer(stack):
    r = await stack.post("/bff/notes", {"text": "\t"}, cookie=stack.session_cookie("writer"))
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "validation_failed"
    assert r.json()["error"]["details"] == {"text": "must be 1 to 500 characters without control characters"}
    r = await stack.http.post(
        "/api/notes", content=b'{"text": "lone \\ud800"}', headers=bearer(stack, "writer")
    )
    assert r.status_code == 400


async def test_api_post_without_content_type(stack):
    h = bearer(stack, "writer")
    r = await stack.http.post("/api/notes", content=b'{"text":"plain"}', headers=h)
    assert r.status_code == 201 and r.json()["text"] == "plain"
