import os
import sqlite3
import time
import uuid
from dataclasses import dataclass
from typing import Callable

from fastapi import Depends, FastAPI, Header, HTTPException, Response
from pydantic import BaseModel, Field

from . import db, security

# Hashed once at start so an unknown username costs the same time as a wrong password.
_DUMMY_HASH = security.hash_password("authvault-dummy-password")


@dataclass
class Settings:
    db_path: str
    jwt_secret: str
    enc_key: bytes
    access_ttl: int = 900  # 15 minutes
    refresh_ttl: int = 7 * 86400  # 7 days
    max_failures: int = 5
    lock_seconds: int = 900


def settings_from_env() -> Settings:
    """Read secrets from the environment. There are no default secrets on purpose."""
    secret = os.environ.get("AUTHVAULT_JWT_SECRET", "")
    key = os.environ.get("AUTHVAULT_ENC_KEY", "")
    if len(secret) < 32:
        raise RuntimeError("AUTHVAULT_JWT_SECRET must be set and at least 32 characters")
    if not key:
        raise RuntimeError("AUTHVAULT_ENC_KEY must be set (see README)")
    return Settings(
        db_path=os.environ.get("AUTHVAULT_DB", "authvault.db"),
        jwt_secret=secret,
        enc_key=security.load_key(key),
    )


class Credentials(BaseModel):
    username: str = Field(min_length=3, max_length=32, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=10, max_length=128)


class LoginBody(BaseModel):
    username: str = Field(max_length=32)
    password: str = Field(max_length=128)


class RefreshBody(BaseModel):
    refresh_token: str = Field(max_length=200)


class NoteBody(BaseModel):
    text: str = Field(min_length=1, max_length=10_000)


def create_app(settings: Settings, now: Callable[[], float] = time.time) -> FastAPI:
    app = FastAPI(title="authvault")
    db.init_db(settings.db_path)

    def issue_tokens(conn: sqlite3.Connection, user_id: int, family_id: str) -> dict:
        t = now()
        refresh = security.new_refresh_token()
        conn.execute(
            "INSERT INTO refresh_tokens (token_hash, user_id, family_id, expires_at) VALUES (?,?,?,?)",
            (security.hash_refresh_token(refresh), user_id, family_id, t + settings.refresh_ttl),
        )
        return {
            "access_token": security.create_access_token(user_id, settings.jwt_secret, t, settings.access_ttl),
            "refresh_token": refresh,
            "token_type": "bearer",
            "expires_in": settings.access_ttl,
        }

    def current_user(authorization: str = Header(default="")) -> int:
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise HTTPException(401, "missing bearer token")
        try:
            user_id = security.decode_access_token(token, settings.jwt_secret, now())
        except security.TokenError:
            raise HTTPException(401, "invalid or expired token")
        with db.connect(settings.db_path) as conn:
            if conn.execute("SELECT 1 FROM users WHERE id = ?", (user_id,)).fetchone() is None:
                raise HTTPException(401, "invalid or expired token")
        return user_id

    @app.post("/register", status_code=201)
    def register(body: Credentials):
        with db.connect(settings.db_path) as conn:
            try:
                cur = conn.execute(
                    "INSERT INTO users (username, password_hash, created_at) VALUES (?,?,?)",
                    (body.username, security.hash_password(body.password), now()),
                )
            except sqlite3.IntegrityError:
                raise HTTPException(409, "username already taken")
            return {"id": cur.lastrowid, "username": body.username}

    @app.post("/login")
    def login(body: LoginBody):
        t = now()
        with db.connect(settings.db_path) as conn:
            attempt = conn.execute(
                "SELECT failures, locked_until FROM login_attempts WHERE username = ?", (body.username,)
            ).fetchone()
            if attempt is not None and attempt["locked_until"] > t:
                retry = int(attempt["locked_until"] - t) + 1
                raise HTTPException(429, "too many failed attempts", headers={"Retry-After": str(retry)})

            user = conn.execute(
                "SELECT id, password_hash FROM users WHERE username = ?", (body.username,)
            ).fetchone()
            stored = user["password_hash"] if user else _DUMMY_HASH
            ok = security.verify_password(body.password, stored) and user is not None

            if ok:
                conn.execute("DELETE FROM login_attempts WHERE username = ?", (body.username,))
                return issue_tokens(conn, user["id"], uuid.uuid4().hex)

            failures = (attempt["failures"] if attempt else 0) + 1
            locked_until = 0.0
            if failures >= settings.max_failures:
                failures, locked_until = 0, t + settings.lock_seconds
            conn.execute(
                "INSERT INTO login_attempts (username, failures, locked_until) VALUES (?,?,?) "
                "ON CONFLICT(username) DO UPDATE SET failures = excluded.failures, locked_until = excluded.locked_until",
                (body.username, failures, locked_until),
            )
        # Same message for an unknown user and a wrong password: no username probing.
        raise HTTPException(401, "invalid credentials")

    @app.post("/refresh")
    def refresh(body: RefreshBody):
        t = now()
        outcome = "invalid"
        tokens = None
        with db.connect(settings.db_path) as conn:
            row = conn.execute(
                "SELECT user_id, family_id, used, revoked, expires_at FROM refresh_tokens WHERE token_hash = ?",
                (security.hash_refresh_token(body.refresh_token),),
            ).fetchone()
            if row is not None and not row["revoked"] and row["expires_at"] > t:
                if row["used"]:
                    # An old token came back: someone copied it. Kill the whole session family.
                    conn.execute("UPDATE refresh_tokens SET revoked = 1 WHERE family_id = ?", (row["family_id"],))
                    outcome = "reuse"
                else:
                    conn.execute(
                        "UPDATE refresh_tokens SET used = 1 WHERE token_hash = ?",
                        (security.hash_refresh_token(body.refresh_token),),
                    )
                    tokens = issue_tokens(conn, row["user_id"], row["family_id"])
                    outcome = "ok"
        if outcome == "ok":
            return tokens
        if outcome == "reuse":
            raise HTTPException(401, "refresh token reuse detected; session revoked")
        raise HTTPException(401, "invalid refresh token")

    @app.post("/logout", status_code=204)
    def logout(body: RefreshBody):
        with db.connect(settings.db_path) as conn:
            row = conn.execute(
                "SELECT family_id FROM refresh_tokens WHERE token_hash = ?",
                (security.hash_refresh_token(body.refresh_token),),
            ).fetchone()
            if row is not None:
                conn.execute("UPDATE refresh_tokens SET revoked = 1 WHERE family_id = ?", (row["family_id"],))
        return Response(status_code=204)

    @app.get("/me")
    def me(user_id: int = Depends(current_user)):
        with db.connect(settings.db_path) as conn:
            row = conn.execute("SELECT id, username FROM users WHERE id = ?", (user_id,)).fetchone()
        return {"id": row["id"], "username": row["username"]}

    @app.post("/notes", status_code=201)
    def create_note(body: NoteBody, user_id: int = Depends(current_user)):
        nonce, ciphertext = security.encrypt(
            settings.enc_key, body.text.encode("utf-8"), aad=f"user:{user_id}".encode()
        )
        with db.connect(settings.db_path) as conn:
            cur = conn.execute(
                "INSERT INTO notes (user_id, nonce, ciphertext, created_at) VALUES (?,?,?,?)",
                (user_id, nonce, ciphertext, now()),
            )
            return {"id": cur.lastrowid}

    @app.get("/notes/{note_id}")
    def read_note(note_id: int, user_id: int = Depends(current_user)):
        with db.connect(settings.db_path) as conn:
            row = conn.execute(
                "SELECT nonce, ciphertext FROM notes WHERE id = ? AND user_id = ?", (note_id, user_id)
            ).fetchone()
        if row is None:
            raise HTTPException(404, "note not found")
        try:
            text = security.decrypt(
                settings.enc_key, row["nonce"], row["ciphertext"], aad=f"user:{user_id}".encode()
            )
        except security.DecryptError:
            raise HTTPException(500, "stored note failed integrity check")
        return {"id": note_id, "text": text.decode("utf-8")}

    return app
