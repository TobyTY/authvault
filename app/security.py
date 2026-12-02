"""Password hashing, access tokens and authenticated encryption.

Three separate jobs, kept apart on purpose:

* Passwords are HASHED (one way). Nobody, including the server, can get one back.
* Access tokens are SIGNED (HMAC-SHA256 JWT). Anyone can read them; nobody can change them.
* Notes are ENCRYPTED (AES-256-GCM). The key holder can read them; any change is detected.
"""
import base64
import hashlib
import hmac
import os
import secrets

import jwt
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ISSUER = "authvault"
SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_LEN = 32


class TokenError(Exception):
    """The token is missing, malformed, tampered with, expired or of the wrong type."""


class DecryptError(Exception):
    """The ciphertext was changed, or the key or associated data is wrong."""


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


# ---------------------------------------------------------------- passwords
def hash_password(password: str) -> str:
    """Return a self-describing scrypt hash: algorithm, cost, salt and digest."""
    salt = os.urandom(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=SCRYPT_LEN
    )
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${_b64(salt)}${_b64(digest)}"


def verify_password(password: str, stored: str) -> bool:
    """Check a password against a stored hash in constant time."""
    try:
        algo, n, r, p, salt_b64, digest_b64 = stored.split("$")
        if algo != "scrypt":
            return False
        expected = _unb64(digest_b64)
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=_unb64(salt_b64),
            n=int(n),
            r=int(r),
            p=int(p),
            dklen=len(expected),
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)


# ------------------------------------------------------------ access tokens
def create_access_token(user_id: int, secret: str, now: float, ttl: int = 900) -> str:
    payload = {
        "iss": ISSUER,
        "sub": str(user_id),
        "iat": int(now),
        "exp": int(now) + ttl,
        "typ": "access",
    }
    return jwt.encode(payload, secret, algorithm="HS256")


def decode_access_token(token: str, secret: str, now: float) -> int:
    """Return the user id, or raise TokenError.

    Only HS256 is accepted, so a token with ``alg: none`` or another algorithm fails.
    Expiry is checked against the injected clock so tests can move time.
    """
    try:
        payload = jwt.decode(
            token,
            secret,
            algorithms=["HS256"],
            issuer=ISSUER,
            options={
                "verify_exp": False,  # checked below against the injected clock
                "verify_iat": False,
                "verify_nbf": False,
                "require": ["exp", "iat", "sub", "iss"],
            },
        )
    except jwt.PyJWTError as exc:
        raise TokenError("invalid token") from exc
    if payload.get("typ") != "access":
        raise TokenError("wrong token type")
    if now >= payload["exp"]:
        raise TokenError("token expired")
    try:
        return int(payload["sub"])
    except ValueError as exc:
        raise TokenError("invalid subject") from exc


def new_refresh_token() -> str:
    """An opaque random token. Only its SHA-256 hash is stored."""
    return secrets.token_urlsafe(32)


def hash_refresh_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


# ------------------------------------------------------ authenticated encryption
def load_key(encoded: str) -> bytes:
    """Decode a base64 AES-256 key (32 bytes)."""
    key = _unb64(encoded)
    if len(key) != 32:
        raise ValueError("encryption key must be 32 bytes (base64 encoded)")
    return key


def generate_key() -> str:
    return _b64(AESGCM.generate_key(bit_length=256))


def encrypt(key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    """AES-256-GCM with a fresh 96-bit nonce. ``aad`` binds the data to its owner."""
    nonce = os.urandom(12)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, aad)


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise DecryptError("ciphertext failed authentication") from exc
