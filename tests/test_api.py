import sqlite3

import pytest

from app.main import settings_from_env
from tests.conftest import PASSWORD, bearer


def tokens(login, **kw):
    r = login(**kw)
    assert r.status_code == 200, r.text
    return r.json()


# ------------------------------------------------------------ registration
def test_register_and_duplicate(register):
    assert register().status_code == 201
    assert register().status_code == 409


def test_short_password_rejected(register):
    assert register(password="short").status_code == 422


def test_bad_username_rejected(register):
    assert register(username="no spaces!").status_code == 422


def test_password_is_not_stored_in_plain_text(register, settings):
    register()
    with sqlite3.connect(settings.db_path) as conn:
        stored = conn.execute("SELECT password_hash FROM users").fetchone()[0]
    assert PASSWORD not in stored
    assert stored.startswith("scrypt$")


# ------------------------------------------------------------------- login
def test_login_and_me(client, register, login):
    register()
    t = tokens(login)
    r = client.get("/me", headers=bearer(t["access_token"]))
    assert r.status_code == 200 and r.json()["username"] == "alice"


def test_wrong_password_and_unknown_user_look_the_same(register, login):
    register()
    wrong = login(password="not the password")
    unknown = login(username="nobody")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()


def test_lockout_after_repeated_failures_then_unlocks(register, login, clock):
    register()
    for _ in range(5):
        assert login(password="wrong password!!").status_code == 401
    locked = login()  # even the correct password is refused while locked
    assert locked.status_code == 429
    assert "Retry-After" in locked.headers
    clock.advance(901)
    assert login().status_code == 200


def test_success_resets_failure_count(register, login):
    register()
    for _ in range(4):
        login(password="wrong password!!")
    assert login().status_code == 200
    for _ in range(4):
        assert login(password="wrong password!!").status_code == 401
    assert login().status_code == 200


# ------------------------------------------------------------ access tokens
def test_no_token_is_401(client):
    assert client.get("/me").status_code == 401
    assert client.post("/notes", json={"text": "x"}).status_code == 401


def test_expired_token_is_401(client, register, login, clock):
    register()
    t = tokens(login)
    clock.advance(901)
    assert client.get("/me", headers=bearer(t["access_token"])).status_code == 401


def test_tampered_token_is_401(client, register, login):
    register()
    t = tokens(login)["access_token"]
    bad = t[:-3] + ("AAA" if not t.endswith("AAA") else "BBB")
    assert client.get("/me", headers=bearer(bad)).status_code == 401


def test_refresh_token_cannot_be_used_as_access_token(client, register, login):
    register()
    t = tokens(login)
    assert client.get("/me", headers=bearer(t["refresh_token"])).status_code == 401


# -------------------------------------------------------- refresh rotation
def test_refresh_rotates_tokens(client, register, login):
    register()
    t1 = tokens(login)
    r = client.post("/refresh", json={"refresh_token": t1["refresh_token"]})
    assert r.status_code == 200
    t2 = r.json()
    assert t2["refresh_token"] != t1["refresh_token"]
    assert client.get("/me", headers=bearer(t2["access_token"])).status_code == 200


def test_reusing_an_old_refresh_token_revokes_the_session(client, register, login):
    register()
    t1 = tokens(login)
    t2 = client.post("/refresh", json={"refresh_token": t1["refresh_token"]}).json()
    reuse = client.post("/refresh", json={"refresh_token": t1["refresh_token"]})
    assert reuse.status_code == 401
    # the newest token from the same session is now dead too
    assert client.post("/refresh", json={"refresh_token": t2["refresh_token"]}).status_code == 401


def test_refresh_token_expires(client, register, login, clock):
    register()
    t = tokens(login)
    clock.advance(7 * 86400 + 1)
    assert client.post("/refresh", json={"refresh_token": t["refresh_token"]}).status_code == 401


def test_logout_revokes_session(client, register, login):
    register()
    t = tokens(login)
    assert client.post("/logout", json={"refresh_token": t["refresh_token"]}).status_code == 204
    assert client.post("/refresh", json={"refresh_token": t["refresh_token"]}).status_code == 401


def test_unknown_refresh_token_is_401(client):
    assert client.post("/refresh", json={"refresh_token": "made-up"}).status_code == 401


# ---------------------------------------------------------- encrypted notes
def test_note_round_trip(client, register, login):
    register()
    h = bearer(tokens(login)["access_token"])
    nid = client.post("/notes", json={"text": "wifi password is hunter2"}, headers=h).json()["id"]
    r = client.get(f"/notes/{nid}", headers=h)
    assert r.status_code == 200 and r.json()["text"] == "wifi password is hunter2"


def test_note_is_encrypted_at_rest(client, register, login, settings):
    register()
    h = bearer(tokens(login)["access_token"])
    client.post("/notes", json={"text": "wifi password is hunter2"}, headers=h)
    with sqlite3.connect(settings.db_path) as conn:
        blob = conn.execute("SELECT ciphertext FROM notes").fetchone()[0]
    assert b"hunter2" not in blob


def test_other_user_cannot_read_a_note(client, register, login):
    register("alice")
    register("bob")
    ha = bearer(tokens(login, username="alice")["access_token"])
    hb = bearer(tokens(login, username="bob")["access_token"])
    nid = client.post("/notes", json={"text": "alice only"}, headers=ha).json()["id"]
    assert client.get(f"/notes/{nid}", headers=hb).status_code == 404


def test_tampered_stored_note_is_reported_not_returned(client, register, login, settings):
    register()
    h = bearer(tokens(login)["access_token"])
    nid = client.post("/notes", json={"text": "important"}, headers=h).json()["id"]
    with sqlite3.connect(settings.db_path) as conn:
        ct = bytearray(conn.execute("SELECT ciphertext FROM notes WHERE id=?", (nid,)).fetchone()[0])
        ct[0] ^= 1
        conn.execute("UPDATE notes SET ciphertext=? WHERE id=?", (bytes(ct), nid))
        conn.commit()
    r = client.get(f"/notes/{nid}", headers=h)
    assert r.status_code == 500
    assert "important" not in r.text


def test_note_moved_to_another_user_does_not_decrypt(client, register, login, settings):
    """AAD binds a note to its owner, so editing the owner column breaks decryption."""
    register("alice")
    register("bob")
    ha = bearer(tokens(login, username="alice")["access_token"])
    hb = bearer(tokens(login, username="bob")["access_token"])
    nid = client.post("/notes", json={"text": "alice only"}, headers=ha).json()["id"]
    with sqlite3.connect(settings.db_path) as conn:
        conn.execute("UPDATE notes SET user_id=2 WHERE id=?", (nid,))
        conn.commit()
    assert client.get(f"/notes/{nid}", headers=hb).status_code == 500


# ----------------------------------------------------------------- config
def test_app_refuses_to_start_without_secrets(monkeypatch):
    monkeypatch.delenv("AUTHVAULT_JWT_SECRET", raising=False)
    monkeypatch.delenv("AUTHVAULT_ENC_KEY", raising=False)
    with pytest.raises(RuntimeError):
        settings_from_env()
