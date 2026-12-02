# authvault

A small authentication and encryption service. Users register, log in, and store notes that are encrypted before they reach the database.

Python, FastAPI, SQLite, pytest. 41 tests.

I built it to learn how the pieces of authentication fit together, and to keep three ideas apart that people often mix up:

| Job | Tool here | Why |
|---|---|---|
| Store passwords | **Hash** (scrypt, random salt per user) | One way. The server cannot recover a password, so a stolen database does not give passwords away. |
| Prove who is calling | **Sign** (JWT, HMAC-SHA256) | Anyone can read the token. Nobody can change it without the secret. |
| Keep notes private | **Encrypt** (AES-256-GCM) | The key holder can read them. Any change to the stored bytes is detected. |

## What it does

- **Registration and login.** Passwords are hashed with scrypt and checked in constant time. A wrong password and an unknown user get the same answer, and an unknown user costs the same time, so usernames cannot be probed.
- **Short-lived access tokens.** 15 minutes. Only HS256 is accepted, so `alg: none` tokens and tokens from another issuer are refused.
- **Refresh tokens with rotation.** Each refresh gives a new token and retires the old one. If an old one is used again, someone copied it, so the whole session family is revoked. Only the SHA-256 hash of a refresh token is stored.
- **Brute-force guard.** Five failed logins lock that username for 15 minutes (`429` with `Retry-After`). A success resets the count.
- **Encrypted notes.** Each note gets a fresh random nonce. The owner id is bound in as associated data, so moving a note to another user breaks decryption.
- **No default secrets.** The server will not start without `AUTHVAULT_JWT_SECRET` and `AUTHVAULT_ENC_KEY`.

## Run it

```
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt

# generate an encryption key once, keep it out of git
python -c "from app.security import generate_key; print(generate_key())"

set AUTHVAULT_JWT_SECRET=<at least 32 random characters>
set AUTHVAULT_ENC_KEY=<the key from above>
python run.py
```

Endpoints: `POST /register`, `POST /login`, `POST /refresh`, `POST /logout`, `GET /me`, `POST /notes`, `GET /notes/{id}`.

Run the tests: `python -m pytest`

## What the tests cover

- Password hashes differ per user, verify correctly, never contain the password, and malformed hashes fail safely.
- Tokens: expired, tampered, wrong secret, wrong issuer, `alg: none`, and a refresh token used as an access token are all refused.
- Rotation: a reused refresh token kills the session, including the newest token.
- Lockout and unlock after the timer.
- Notes: round trip, ciphertext does not contain the text, another user gets 404, a changed ciphertext is reported instead of returned, and a note moved to another owner will not decrypt.

## What it does not do

- It does not provide TLS. Run it behind HTTPS in any real use; tokens and passwords cross the wire in plain text otherwise.
- The encryption key lives in an environment variable. Real systems keep it in a key manager and support key rotation. This project does not.
- Lockout is per username, so an attacker can lock a user out on purpose. A real service would add per-IP limits.
- SQLite and a single process. Not built for scale.
