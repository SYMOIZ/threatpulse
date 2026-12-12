"""User accounts and sessions for ThreatPulse.

- Passwords: scrypt (N=2^14, r=8, p=1) with a 16-byte random salt; compared in constant time.
- Sessions: 32-byte random token in an HttpOnly, Secure, SameSite=Lax cookie; only its SHA-256 is stored.
- Brute force: 10 failed sign-ins lock the account for 15 minutes.
"""
import base64
import hashlib
import hmac
import re
import secrets

from .tp_common import q

COOKIE = "tp_session"
SESSION_DAYS = 7
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[A-Za-z]{2,24}$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id bigserial PRIMARY KEY, email text NOT NULL UNIQUE, name text NOT NULL, pw_hash text NOT NULL,
  failed int NOT NULL DEFAULT 0, locked_until timestamptz, created timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS sessions (
  token_hash text PRIMARY KEY, user_id bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires timestamptz NOT NULL);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions (user_id);
"""
_ready = False


class AuthError(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code, self.msg = code, msg


def ensure_schema():
    global _ready
    if not _ready:
        q(SCHEMA)
        _ready = True


def hash_password(pw):
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return "scrypt$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(dk).decode()


def check_password(pw, stored):
    try:
        _, s, h = stored.split("$")
        dk = hashlib.scrypt(pw.encode(), salt=base64.b64decode(s), n=2 ** 14, r=8, p=1, dklen=32)
        return hmac.compare_digest(dk, base64.b64decode(h))
    except Exception:
        return False


def _token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def _new_session(user_id):
    token = secrets.token_urlsafe(32)
    q("INSERT INTO sessions (token_hash, user_id, expires) VALUES (%s, %s, now() + make_interval(days => %s))",
      (_token_hash(token), user_id, SESSION_DAYS))
    q("DELETE FROM sessions WHERE expires < now()")
    return token


def _validate(email, password, name=None):
    email = (email or "").strip().lower()
    if not EMAIL_RE.match(email):
        raise AuthError(400, "Enter a valid email address.")
    if not isinstance(password, str) or not (10 <= len(password) <= 128):
        raise AuthError(400, "Password must be 10 to 128 characters.")
    if name is not None:
        name = re.sub(r"[\x00-\x1f<>]", "", str(name)).strip()[:60]
        if not name:
            raise AuthError(400, "Enter your name.")
    return email, name


def signup(body):
    ensure_schema()
    email, name = _validate(body.get("email"), body.get("password"), body.get("name"))
    rows = q("INSERT INTO users (email, name, pw_hash) VALUES (%s, %s, %s) ON CONFLICT (email) DO NOTHING RETURNING id",
             (email, name, hash_password(body["password"])))
    if not rows:
        raise AuthError(409, "An account with this email already exists. Sign in instead.")
    return {"user": {"email": email, "name": name}}, _new_session(rows[0]["id"])


def login(body):
    ensure_schema()
    email, _ = _validate(body.get("email"), body.get("password"))
    rows = q("SELECT id, name, pw_hash, failed, locked_until > now() AS locked FROM users WHERE email = %s", (email,))
    if not rows:
        hash_password("timing-equaliser")  # same cost whether or not the account exists
        raise AuthError(401, "Wrong email or password.")
    u = rows[0]
    if u["locked"]:
        raise AuthError(429, "Too many failed attempts. Try again in 15 minutes.")
    if not check_password(body["password"], u["pw_hash"]):
        q("UPDATE users SET failed = failed + 1, locked_until = CASE WHEN failed + 1 >= 10 "
          "THEN now() + interval '15 minutes' ELSE locked_until END WHERE id = %s", (u["id"],))
        raise AuthError(401, "Wrong email or password.")
    q("UPDATE users SET failed = 0, locked_until = NULL WHERE id = %s", (u["id"],))
    return {"user": {"email": email, "name": u["name"]}}, _new_session(u["id"])


def current_user(token):
    if not token:
        return None
    ensure_schema()
    rows = q("SELECT u.id, u.email, u.name FROM sessions s JOIN users u ON u.id = s.user_id "
             "WHERE s.token_hash = %s AND s.expires > now()", (_token_hash(token),))
    return rows[0] if rows else None


def logout(token):
    if token:
        ensure_schema()
        q("DELETE FROM sessions WHERE token_hash = %s", (_token_hash(token),))


def cookie_header(token, clear=False):
    if clear:
        return f"{COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0"
    return f"{COOKIE}={token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age={SESSION_DAYS * 86400}"
