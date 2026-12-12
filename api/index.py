"""ThreatPulse API on Vercel (Python runtime) backed by Neon Postgres.

Routes (all GET):
  /api/v1/feed  /api/v1/stats  /api/v1/collection/status  /api/v1/cves  /api/v1/cves/{id}
  /api/v1/nodes?id=  /api/v1/alerts  /api/v1/graph?id=&depth=  /api/v1/search?q=&type=
  /api/v1/analytics/trends  /api/v1/reports  /api/v1/reports/{id}
  /api/cron/{kev|nvd|attack|feodo|report}   (Vercel Cron; requires Authorization: Bearer $CRON_SECRET)
  POST /api/auth/signup | /api/auth/login | /api/auth/logout,  GET /api/auth/me
Every /api/v1 route requires a signed-in session cookie.
Every query is parameterised; inputs are allow-listed and length-limited.
"""
import hmac
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, unquote, urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _tp import auth, projects  # noqa: E402
from _tp.tp_common import q, read_status  # noqa: E402

SOURCES = ["kev", "nvd", "attack", "feodo"]
SEVS = {"critical", "high", "medium", "low"}
ID_RE = re.compile(r"^[A-Za-z0-9:._/\- ]{1,120}$")
MAX_NODES = 100
COLS = "id, type, label, sev, source, props, first_seen, updated"


class HttpError(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code, self.msg = code, msg


def iso(v):
    return v.strftime("%Y-%m-%dT%H:%M:%SZ") if hasattr(v, "strftime") else v


def shape(r, prefix=""):
    """Flatten a nodes row into the field names the portal reads."""
    p = r.get("props") or {}
    out = {**p, "id": r["id"], "type": r["type"], "label": r["label"], "sev": r["sev"], "source": r["source"],
           "firstSeen": iso(r["first_seen"]), "updated": iso(r["updated"])}
    return {prefix + k: v for k, v in out.items()} if prefix else out


def page(items, qs, default=50):
    lim = max(1, min(int(qs.get("limit", default) or default), 200))
    off = max(0, int(qs.get("offset", 0) or 0))
    return {"items": items[off:off + lim], "total": len(items), "offset": off, "limit": lim}


def find(id_):
    rows = q(f"SELECT {COLS} FROM nodes WHERE id = %s", (id_,))
    return shape(rows[0]) if rows else None


def neighbours(id_, lim=40):
    rows = q(f"""SELECT e.rel, (e.a = %s) AS outgoing, n.{COLS.replace(', ', ', n.')}
                FROM edges e JOIN nodes n ON n.id = CASE WHEN e.a = %s THEN e.b ELSE e.a END
                WHERE e.a = %s OR e.b = %s LIMIT %s""", (id_, id_, id_, id_, lim))
    return [{**shape(r, "m_"), "rel": r["rel"], "outgoing": r["outgoing"]} for r in rows]


# ------------------------------------------------------------------ endpoints
def feed(qs):
    lim = min(int(qs.get("limit", 40) or 40), 100)
    rows = q(f"SELECT {COLS} FROM nodes WHERE type IN ('cve','ip','domain','malware','threat') "
             "ORDER BY updated DESC LIMIT %s", (lim,))
    return {"items": [shape(r) for r in rows]}


def stats(qs):
    r = q("""SELECT (SELECT count(*) FROM nodes WHERE first_seen >= now() - interval '1 day') AS new24h,
                    (SELECT count(*) FROM nodes WHERE type = 'cve') AS cves,
                    (SELECT count(*) FROM edges) AS relationships,
                    (SELECT count(*) FROM alerts WHERE time >= now() - interval '1 day') AS alerts24h""")[0]
    return dict(r)


def status(qs):
    return {"sources": [{**read_status(s), "source": s} for s in SOURCES]}


def cves(qs):
    where, p = ["type = 'cve'"], []
    if qs.get("kev") == "true":
        where.append("(props->>'kev')::boolean IS TRUE")
    sev = qs.get("severity")
    if sev:
        if sev not in SEVS:
            raise HttpError(400, "severity must be critical, high, medium or low")
        where.append("sev = %s")
        p.append(sev)
    since = qs.get("since") or ""
    if since:
        if not re.match(r"^\d{4}-\d{2}-\d{2}$", since):
            raise HttpError(400, "since must be YYYY-MM-DD")
        where.append("coalesce(props->>'published', props->>'kevDate') >= %s")
        p.append(since)
    text = (qs.get("q") or "").strip().lower()[:100]
    if text:
        where.append("(lower(id) LIKE %s OR lower(props->>'description') LIKE %s)")
        p += [text + "%", "%" + text + "%"]
    lim = max(1, min(int(qs.get("limit", 50) or 50), 200))
    off = max(0, int(qs.get("offset", 0) or 0))
    rows = q(f"SELECT {COLS} FROM nodes WHERE {' AND '.join(where)} "
             "ORDER BY coalesce(props->>'published', props->>'kevDate') DESC NULLS LAST LIMIT %s OFFSET %s",
             (*p, lim, off))
    return {"items": [shape(r) for r in rows], "offset": off, "limit": lim}


def node(id_):
    if not ID_RE.match(id_ or ""):
        raise HttpError(400, "invalid id")
    item = find(id_)
    if not item:
        raise HttpError(404, "not found")
    return {"item": item, "related": neighbours(id_, 60)}


def default_seed():
    rows = q("""SELECT id FROM nodes WHERE type = 'cve' AND sev = 'critical' AND (props->>'kev')::boolean IS TRUE
                ORDER BY props->>'kevDate' DESC NULLS LAST LIMIT 1""")
    if not rows:
        rows = q("SELECT id FROM nodes WHERE type = 'cve' AND sev = 'critical' ORDER BY updated DESC LIMIT 1")
    if not rows:
        rows = q("SELECT n.id FROM alerts a JOIN nodes n ON n.id = a.node ORDER BY a.time DESC LIMIT 1")
    return rows[0]["id"] if rows else None


def graph(qs):
    req = qs.get("id") or ""
    if req and not ID_RE.match(req):
        raise HttpError(400, "invalid id")
    id_ = req or default_seed()
    center = find(id_) if id_ else None
    if not center:
        msg = f"{req} is not in the graph yet." if req else "No data in the graph yet."
        return {"center": id_, "nodes": [], "edges": [], "message": msg}
    depth = 2 if qs.get("depth") == "2" else 1
    nodes, edges = {id_: center}, []
    first = neighbours(id_, 40)
    for r in first:
        nodes[r["m_id"]] = {k[2:]: v for k, v in r.items() if k.startswith("m_")}
        edges.append({"a": id_, "b": r["m_id"], "rel": r["rel"]})
    if depth == 2:
        for r in first[:12]:
            if len(nodes) >= MAX_NODES:
                break
            for r2 in neighbours(r["m_id"], 6):
                if len(nodes) >= MAX_NODES and r2["m_id"] not in nodes:
                    continue
                nodes.setdefault(r2["m_id"], {k[2:]: v for k, v in r2.items() if k.startswith("m_")})
                edges.append({"a": r["m_id"], "b": r2["m_id"], "rel": r2["rel"]})
    # The same edge can be reached from both ends during depth-2 expansion: keep one copy.
    seen, unique = set(), []
    for e in edges:
        key = (min(e["a"], e["b"]), max(e["a"], e["b"]), e["rel"])
        if key not in seen:
            seen.add(key)
            unique.append(e)
    return {"center": id_, "nodes": list(nodes.values()), "edges": unique[:MAX_NODES * 2]}


def search(qs):
    raw = (qs.get("q") or "").strip()[:100]
    t = qs.get("type", "all")
    allowed = {"cve", "ip", "domain", "malware"}
    if t != "all" and t not in allowed:
        raise HttpError(400, "type must be ip, domain, malware, cve or all")
    if len(raw) < 2:
        return {"items": [], "message": "Type at least 2 characters."}
    low = raw.lower()
    types = sorted(allowed) if t == "all" else [t]
    # Prefix match on indexed lower(id) / lower(label); domains also match by suffix (e.g. ".com").
    rows = q(f"""SELECT {COLS} FROM nodes WHERE type = ANY(%s)
                 AND (lower(id) LIKE %s OR lower(label) LIKE %s OR (type = 'domain' AND lower(id) LIKE %s))
                 ORDER BY updated DESC LIMIT 50""", (types, low + "%", low + "%", "%" + low))
    items = [shape(r) for r in rows]
    return {"items": items, "message": "" if items else "No match."}


def trends(qs):
    days = min(int(qs.get("days", 30) or 30), 90)
    frm = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d")
    daily = q("""SELECT props->>'published' AS day, sev, count(*) AS c FROM nodes
                 WHERE type = 'cve' AND props->>'published' >= %s GROUP BY 1, 2""", (frm,))
    kev = q("""SELECT props->>'kevDate' AS day, count(*) AS c FROM nodes
               WHERE type = 'cve' AND props->>'kevDate' >= %s GROUP BY 1""", (frm,))
    by_type = q("SELECT type, count(*) AS c FROM nodes GROUP BY type")
    by_source = q("SELECT source, count(*) AS c FROM nodes WHERE source IS NOT NULL GROUP BY source")
    return {"from": frm, "daily": daily, "kevDaily": kev, "byType": by_type, "bySource": by_source}


def alerts(qs):
    rows = q("SELECT key, sev, title, related, node, source, time FROM alerts ORDER BY time DESC LIMIT 200")
    return {"items": [{**r, "time": iso(r["time"])} for r in rows]}


def reports(qs):
    return {"items": q("SELECT id FROM reports ORDER BY id DESC LIMIT 60")}


def report(id_):
    if not re.match(r"^\d{4}-\d{2}-\d{2}$", id_ or ""):
        raise HttpError(400, "invalid report id")
    rows = q("SELECT data FROM reports WHERE id = %s", (id_,))
    if not rows:
        raise HttpError(404, "not found")
    return rows[0]["data"]


def cron(job):
    from _tp.store import make_report, run_source
    if job == "report":
        return make_report()
    if job not in SOURCES:
        raise HttpError(404, "unknown job")
    last = read_status(job).get("lastRun") or ""
    recent = (datetime.now(timezone.utc) - timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    if last > recent:  # guard against hammering the public feeds (NVD rate limits)
        return {"ok": True, "skipped": "ran less than 10 minutes ago", "lastRun": last}
    return run_source(job)


ROUTES = [
    (re.compile(r"^/v1/feed$"), lambda m, qs: feed(qs)),
    (re.compile(r"^/v1/stats$"), lambda m, qs: stats(qs)),
    (re.compile(r"^/v1/collection/status$"), lambda m, qs: status(qs)),
    (re.compile(r"^/v1/cves$"), lambda m, qs: cves(qs)),
    (re.compile(r"^/v1/cves/([^/]+)$"), lambda m, qs: node(m.group(1))),
    (re.compile(r"^/v1/nodes$"), lambda m, qs: node(qs.get("id", ""))),
    (re.compile(r"^/v1/alerts$"), lambda m, qs: alerts(qs)),
    (re.compile(r"^/v1/graph$"), lambda m, qs: graph(qs)),
    (re.compile(r"^/v1/search$"), lambda m, qs: search(qs)),
    (re.compile(r"^/v1/analytics/trends$"), lambda m, qs: trends(qs)),
    (re.compile(r"^/v1/reports$"), lambda m, qs: reports(qs)),
    (re.compile(r"^/v1/reports/([^/]+)$"), lambda m, qs: report(m.group(1))),
    (re.compile(r"^/cron/([a-z]+)$"), lambda m, qs: cron(m.group(1))),
]


def split(raw_path):
    u = urlparse(raw_path)
    path = unquote(u.path)
    path = path[path.index("/api") + 4:] if "/api" in path else path
    return path, {k: v[0] for k, v in parse_qs(u.query).items()}


def dispatch(raw_path):
    path, qs = split(raw_path)
    for rx, fn in ROUTES:
        m = rx.match(path)
        if m:
            return 200, fn(m, qs)
    raise HttpError(404, "not found")


def session_token(headers):
    for part in (headers.get("Cookie") or "").split(";"):
        k, _, v = part.strip().partition("=")
        if k == auth.COOKIE:
            return v
    return None


def cron_allowed(headers):
    """Collection runs may start from: Vercel Cron with CRON_SECRET (recommended), a signed-in user,
    or Vercel Cron's user agent while CRON_SECRET is unset. Each source still runs at most every 10 min."""
    secret = os.environ.get("CRON_SECRET")
    if secret:
        if hmac.compare_digest(headers.get("Authorization") or "", f"Bearer {secret}"):
            return True
    elif (headers.get("User-Agent") or "").startswith("vercel-cron/"):
        return True
    return bool(auth.current_user(session_token(headers)))


class handler(BaseHTTPRequestHandler):
    def _send(self, code, body, cookie=None):
        data = json.dumps(body, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(data)

    def _fail(self, e):
        if isinstance(e, (HttpError, auth.AuthError)):
            return self._send(e.code, {"error": e.msg})
        if isinstance(e, ValueError):
            return self._send(400, {"error": "invalid parameter"})
        print(json.dumps({"msg": "api error", "path": self.path[:200], "error": str(e)[:300]}))
        return self._send(500, {"error": "internal error"})

    def do_GET(self):
        try:
            path, _ = split(self.path)
            if path == "/auth/me":
                user = auth.current_user(session_token(self.headers))
                if not user:
                    raise HttpError(401, "not signed in")
                return self._send(200, {"user": {"email": user["email"], "name": user["name"]}})
            if path.startswith("/cron/"):
                if not cron_allowed(self.headers):
                    raise HttpError(401, "cron secret required")
            else:
                user = auth.current_user(session_token(self.headers))
                if not user:
                    raise HttpError(401, "not signed in")
                if path == "/v1/projects":
                    return self._send(200, projects.list_projects(user))
            code, body = dispatch(self.path)
            self._send(code, body)
        except Exception as e:
            self._fail(e)

    def _read_json(self):
        # JSON-only bodies: a cross-site HTML form cannot send application/json without a CORS preflight.
        if not (self.headers.get("Content-Type") or "").startswith("application/json"):
            raise HttpError(415, "Content-Type must be application/json")
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0 or n > 4096:
            raise HttpError(400, "invalid body")
        body = json.loads(self.rfile.read(n))
        if not isinstance(body, dict):
            raise HttpError(400, "invalid body")
        return body

    def do_POST(self):
        try:
            path, _ = split(self.path)
            if path == "/auth/logout":
                auth.logout(session_token(self.headers))
                return self._send(200, {"ok": True}, auth.cookie_header("", clear=True))
            if path in ("/v1/projects", "/v1/projects/delete", "/v1/projects/scan"):
                user = auth.current_user(session_token(self.headers))
                if not user:
                    raise HttpError(401, "not signed in")
                body = self._read_json()
                try:
                    if path == "/v1/projects":
                        return self._send(200, projects.add_project(user, body))
                    if path == "/v1/projects/delete":
                        return self._send(200, projects.delete_project(user, body))
                    return self._send(200, projects.list_projects(user, trigger_emails=True))
                except ValueError as ve:
                    raise HttpError(400, str(ve))
            if path not in ("/auth/signup", "/auth/login"):
                raise HttpError(404, "not found")
            body = self._read_json()
            result, token = (auth.signup if path == "/auth/signup" else auth.login)(body)
            self._send(200, result, auth.cookie_header(token))
        except json.JSONDecodeError:
            self._send(400, {"error": "invalid JSON"})
        except Exception as e:
            self._fail(e)
