"""Auth unit tests (no database). Run: python -I -m unittest discover -s tests"""
import io
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "api"))
import test_api  # noqa: E402,F401  (installs the psycopg stub when psycopg is missing)
import index  # noqa: E402
from _tp import auth  # noqa: E402


class Passwords(unittest.TestCase):
    def test_hash_roundtrip_and_salt(self):
        h1, h2 = auth.hash_password("correct horse battery"), auth.hash_password("correct horse battery")
        self.assertNotEqual(h1, h2)  # random salt
        self.assertTrue(auth.check_password("correct horse battery", h1))
        self.assertFalse(auth.check_password("wrong password!!", h1))
        self.assertFalse(auth.check_password("x", "garbage"))

    def test_validation(self):
        with self.assertRaises(auth.AuthError):
            auth._validate("not-an-email", "longenoughpw")
        with self.assertRaises(auth.AuthError):
            auth._validate("a@b.com", "short")
        with self.assertRaises(auth.AuthError):
            auth._validate("a@b.com", "longenoughpw", name="  <>  ")
        self.assertEqual(auth._validate(" A@B.com ", "longenoughpw", name="Syed")[0], "a@b.com")

    def test_cookie_flags(self):
        c = auth.cookie_header("tok")
        for flag in ("HttpOnly", "Secure", "SameSite=Lax", "Path=/"):
            self.assertIn(flag, c)
        self.assertIn("Max-Age=0", auth.cookie_header("", clear=True))


class FakeRequest(index.handler):
    """Drive the real handler without a socket."""
    def __init__(self, method, path, headers=None, body=b""):
        self.path, self.headers = path, {**(headers or {})}
        self.rfile, self.wfile = io.BytesIO(body), io.BytesIO()
        self.sent = []
        getattr(self, "do_" + method)()

    def send_response(self, code, message=None):
        self.code = code

    def send_header(self, k, v):
        self.sent.append((k, v))

    def end_headers(self):
        pass

    def json(self):
        return json.loads(self.wfile.getvalue())


class Gate(unittest.TestCase):
    def setUp(self):
        auth.current_user = lambda token: {"id": 1, "email": "a@b.com", "name": "A"} if token == "good" else None
        index.q = test_api.FakeDB()
        os.environ["CRON_SECRET"] = "s3cret-for-tests"

    def test_data_routes_need_session(self):
        self.assertEqual(FakeRequest("GET", "/api/v1/cves").code, 401)
        self.assertEqual(FakeRequest("GET", "/api/v1/cves", {"Cookie": "tp_session=bad"}).code, 401)
        self.assertEqual(FakeRequest("GET", "/api/v1/cves", {"Cookie": "x=1; tp_session=good"}).code, 200)

    def test_cron_access(self):
        self.assertEqual(FakeRequest("GET", "/api/cron/zzz").code, 401)  # anonymous
        self.assertEqual(FakeRequest("GET", "/api/cron/zzz", {"User-Agent": "vercel-cron/1.0"}).code, 401)  # secret set
        self.assertEqual(FakeRequest("GET", "/api/cron/zzz", {"Authorization": "Bearer s3cret-for-tests"}).code, 404)
        self.assertEqual(FakeRequest("GET", "/api/cron/zzz", {"Cookie": "tp_session=good"}).code, 404)  # signed-in user
        del os.environ["CRON_SECRET"]
        self.assertEqual(FakeRequest("GET", "/api/cron/zzz", {"User-Agent": "vercel-cron/1.0"}).code, 404)

    def test_auth_post_requires_json(self):
        r = FakeRequest("POST", "/api/auth/login", {"Content-Type": "application/x-www-form-urlencoded", "Content-Length": "3"}, b"a=b")
        self.assertEqual(r.code, 415)


if __name__ == "__main__":
    unittest.main()
