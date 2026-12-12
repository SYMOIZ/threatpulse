"""Shared helpers backed by Postgres (Neon). Replaces the AWS S3/Neptune helpers with the same names
so the feed parsers in feeds.py run unchanged."""
import json
import os
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

import psycopg
from psycopg.types.json import Jsonb

USER_AGENT = "ThreatPulse/1.0 (threat-intel collector)"
_conn = None

SCHEMA = """
CREATE TABLE IF NOT EXISTS nodes (
  id text PRIMARY KEY, type text NOT NULL, label text, sev text, source text,
  props jsonb NOT NULL DEFAULT '{}'::jsonb,
  first_seen timestamptz NOT NULL DEFAULT now(), updated timestamptz NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS nodes_type_updated ON nodes (type, updated DESC);
CREATE INDEX IF NOT EXISTS nodes_label_prefix ON nodes (type, lower(label) text_pattern_ops);
CREATE INDEX IF NOT EXISTS nodes_id_prefix ON nodes (type, lower(id) text_pattern_ops);
CREATE INDEX IF NOT EXISTS nodes_namekey ON nodes ((props->>'nameKey'));
CREATE INDEX IF NOT EXISTS nodes_cve_date ON nodes ((coalesce(props->>'published', props->>'kevDate')) DESC) WHERE type = 'cve';
CREATE TABLE IF NOT EXISTS edges (
  a text NOT NULL, b text NOT NULL, rel text NOT NULL,
  first_seen timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (a, b, rel));
CREATE INDEX IF NOT EXISTS edges_b ON edges (b);
CREATE TABLE IF NOT EXISTS alerts (
  key text PRIMARY KEY, sev text, title text, related text, node text, source text,
  time timestamptz NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS alerts_time ON alerts (time DESC);
CREATE TABLE IF NOT EXISTS status (source text PRIMARY KEY, data jsonb NOT NULL DEFAULT '{}'::jsonb);
CREATE TABLE IF NOT EXISTS reports (id text PRIMARY KEY, data jsonb NOT NULL);
"""


def db():
    """One autocommit connection per warm function instance. Schema is created idempotently."""
    global _conn
    if _conn is None or _conn.closed:
        url = os.environ.get("DATABASE_URL") or os.environ.get("POSTGRES_URL")
        if not url:
            raise RuntimeError("DATABASE_URL is not set: connect a Neon database to the Vercel project")
        # prepare_threshold=None: no server-side prepared statements, so pooled (PgBouncer) connections work.
        _conn = psycopg.connect(url, autocommit=True, connect_timeout=10, prepare_threshold=None)
        _conn.execute(SCHEMA)
    return _conn


def q(sql, params=None):
    """Run a parameterised query and return rows as dicts."""
    with db().cursor(row_factory=psycopg.rows.dict_row) as cur:
        cur.execute(sql, params or ())
        return cur.fetchall() if cur.description else []


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log(msg, **kw):
    # Structured log line. Never pass secrets here.
    print(json.dumps({"msg": msg, **kw}, default=str))


def http_get(url, headers=None, timeout=60, attempts=3):
    """GET with retries on network errors and 5xx/429 (backoff 5 s, 15 s)."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    for i in range(attempts):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code not in (429, 500, 502, 503, 504) or i == attempts - 1:
                raise
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            if i == attempts - 1:
                raise
        time.sleep(5 * (3 ** i))


def severity_from_cvss(score, kev=False):
    if score is None:
        return "high" if kev else "medium"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


# ---- status records (were status/<source>.json in S3)
def read_status(source):
    rows = q("SELECT data FROM status WHERE source = %s", (source,))
    return rows[0]["data"] if rows else {}


def write_status(source, **fields):
    q("INSERT INTO status (source, data) VALUES (%s, %s) "
      "ON CONFLICT (source) DO UPDATE SET data = status.data || EXCLUDED.data",
      (source, Jsonb({**fields, "source": source})))


# ---- compatibility shims for feeds.py (raw archives are not kept on Vercel)
def s3_get_json(key, default=None):
    if key.startswith("status/") and key.endswith(".json"):
        return read_status(key[len("status/"):-len(".json")]) or default
    return default


def s3_put_bytes(key, data, ctype="application/json"):
    return None


def s3_put_json(key, obj):
    return None
