import base64

import jwt
import pytest

from app import security

NOW = 1_800_000_000.0


def test_hash_is_salted_and_verifies():
    h1 = security.hash_password("a long password")
    h2 = security.hash_password("a long password")
    assert h1 != h2  # different salt each time
    assert security.verify_password("a long password", h1)
    assert security.verify_password("a long password", h2)


def test_wrong_password_fails():
    h = security.hash_password("a long password")
    assert not security.verify_password("a long passwore", h)


def test_plain_text_is_not_in_the_hash():
    assert "a long password" not in security.hash_password("a long password")


@pytest.mark.parametrize("bad", ["", "nonsense", "scrypt$1$2", "md5$1$1$1$AA==$AA=="])
def test_malformed_stored_hash_is_rejected_not_crashed(bad):
    assert security.verify_password("anything", bad) is False


def test_access_token_round_trip():
    token = security.create_access_token(7, "s" * 40, NOW)
    assert security.decode_access_token(token, "s" * 40, NOW + 10) == 7


def test_access_token_expires():
    token = security.create_access_token(7, "s" * 40, NOW, ttl=900)
    with pytest.raises(security.TokenError):
        security.decode_access_token(token, "s" * 40, NOW + 900)


def test_access_token_wrong_secret_rejected():
    token = security.create_access_token(7, "s" * 40, NOW)
    with pytest.raises(security.TokenError):
        security.decode_access_token(token, "t" * 40, NOW)


def test_alg_none_token_rejected():
    forged = jwt.encode(
        {"iss": "authvault", "sub": "7", "iat": int(NOW), "exp": int(NOW) + 900, "typ": "access"},
        key=None,
        algorithm="none",
    )
    with pytest.raises(security.TokenError):
        security.decode_access_token(forged, "s" * 40, NOW)


def test_wrong_issuer_rejected():
    token = jwt.encode(
        {"iss": "someone-else", "sub": "7", "iat": int(NOW), "exp": int(NOW) + 900, "typ": "access"},
        "s" * 40,
        algorithm="HS256",
    )
    with pytest.raises(security.TokenError):
        security.decode_access_token(token, "s" * 40, NOW)


def test_encrypt_decrypt_round_trip():
    key = security.load_key(security.generate_key())
    nonce, ct = security.encrypt(key, b"my secret", aad=b"user:1")
    assert b"my secret" not in ct
    assert security.decrypt(key, nonce, ct, aad=b"user:1") == b"my secret"


def test_nonce_is_never_reused():
    key = security.load_key(security.generate_key())
    nonces = {security.encrypt(key, b"same", aad=b"")[0] for _ in range(200)}
    assert len(nonces) == 200


def test_tampered_ciphertext_is_detected():
    key = security.load_key(security.generate_key())
    nonce, ct = security.encrypt(key, b"my secret", aad=b"user:1")
    flipped = bytes([ct[0] ^ 1]) + ct[1:]
    with pytest.raises(security.DecryptError):
        security.decrypt(key, nonce, flipped, aad=b"user:1")


def test_wrong_associated_data_is_detected():
    key = security.load_key(security.generate_key())
    nonce, ct = security.encrypt(key, b"my secret", aad=b"user:1")
    with pytest.raises(security.DecryptError):
        security.decrypt(key, nonce, ct, aad=b"user:2")


def test_wrong_key_is_detected():
    k1 = security.load_key(security.generate_key())
    k2 = security.load_key(security.generate_key())
    nonce, ct = security.encrypt(k1, b"my secret", aad=b"")
    with pytest.raises(security.DecryptError):
        security.decrypt(k2, nonce, ct, aad=b"")


def test_key_must_be_32_bytes():
    with pytest.raises(ValueError):
        security.load_key(base64.b64encode(b"short").decode())
