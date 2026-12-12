"""Writes parsed feed data into Postgres: nodes, edges, alerts, run status and daily reports."""
from datetime import datetime, timezone

from psycopg.types.json import Jsonb

from .feeds import FETCHERS
from .tp_common import db, log, now_iso, q, write_status

TYPES = {"cve", "product", "weakness", "threat", "malware", "technique", "ip", "domain"}
CORE = ("t", "id", "label", "sev", "source")

UPSERT_NODE = """
INSERT INTO nodes (id, type, label, sev, source, props) VALUES (%s, %s, %s, %s, %s, %s)
ON CONFLICT (id) DO UPDATE SET
  type = EXCLUDED.type,
  label = EXCLUDED.label,
  -- A KEV reload must not overwrite NVD's CVSS-based severity or source.
  sev = CASE WHEN EXCLUDED.type = 'cve' AND EXCLUDED.source = 'CISA KEV' THEN coalesce(nodes.sev, EXCLUDED.sev) ELSE EXCLUDED.sev END,
  source = CASE WHEN EXCLUDED.type = 'cve' AND EXCLUDED.source = 'CISA KEV' THEN coalesce(nodes.source, EXCLUDED.source) ELSE EXCLUDED.source END,
  props = nodes.props || EXCLUDED.props,
  updated = now()
"""


def load(nodes, edges):
    merged = {}
    for n in nodes:
        if n.get("t") not in TYPES or not n.get("id"):
            continue
        cur = merged.setdefault(n["id"], {})
        cur.update({k: v for k, v in n.items() if v is not None and v != ""})
    rows = [(n["id"], n["t"], n.get("label"), n.get("sev"), n.get("source"),
             Jsonb({k: v for k, v in n.items() if k not in CORE})) for n in merged.values()]
    with db().cursor() as cur:
        for i in range(0, len(rows), 1000):
            cur.executemany(UPSERT_NODE, rows[i:i + 1000])
    seen = {(e["a"], e["b"], e.get("rel", "related")) for e in edges
            if e.get("a") in merged and e.get("b") in merged}
    erows = sorted(seen)
    with db().cursor() as cur:
        for i in range(0, len(erows), 2000):
            cur.executemany("INSERT INTO edges (a, b, rel) VALUES (%s, %s, %s) ON CONFLICT DO NOTHING", erows[i:i + 2000])
    # Link abuse.ch malware names to ATT&CK software with the same name.
    q("""INSERT INTO edges (a, b, rel)
         SELECT f.id, m.id, 'same as' FROM nodes f JOIN nodes m ON m.props->>'nameKey' = f.props->>'nameKey'
         WHERE f.id LIKE 'mal:%%' AND m.type = 'malware' AND m.id NOT LIKE 'mal:%%'
         ON CONFLICT DO NOTHING""")
    return len(rows), len(erows)


def add_alerts(alerts):
    rows = [(a["key"], a.get("sev"), a.get("title"), a.get("related"), a.get("node"), a.get("source"))
            for a in alerts if a.get("key")]
    with db().cursor() as cur:
        cur.executemany("INSERT INTO alerts (key, sev, title, related, node, source) VALUES (%s,%s,%s,%s,%s,%s) "
                        "ON CONFLICT (key) DO NOTHING", rows)
    return len(rows)


def run_source(source):
    """Fetch one feed, load it, record status. Used by the Vercel Cron routes."""
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H-%M-%SZ")
    started = now_iso()
    try:
        nodes, edges, alerts = FETCHERS[source](stamp)
        n, e = load(nodes, edges) if (nodes or edges) else (0, 0)
        a = add_alerts(alerts) if alerts else 0
        write_status(source, lastRun=started, ok=True, records=len(nodes), edges=len(edges), error=None,
                     lastSuccess=now_iso(), loadedAt=now_iso(), loadOk=True, loadedNodes=n, loadedEdges=e, loadError=None)
        log("source ok", source=source, nodes=n, edges=e, alerts=a)
        return {"ok": True, "source": source, "nodes": n, "edges": e, "alerts": a}
    except Exception as ex:
        write_status(source, lastRun=started, ok=False, error=str(ex)[:300])
        log("source failed", source=source, error=str(ex)[:300])
        raise


def make_report():
    rid = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    new = q("SELECT count(*) AS c FROM nodes WHERE first_seen >= now() - interval '1 day'")[0]["c"]
    rels = q("SELECT count(*) AS c FROM edges WHERE first_seen >= now() - interval '1 day'")[0]["c"]
    alerts = q("SELECT count(*) AS c FROM alerts WHERE time >= now() - interval '1 day'")[0]["c"]
    crit = q("SELECT id, label, type, sev FROM nodes WHERE sev = 'critical' AND updated >= now() - interval '1 day' "
             "ORDER BY updated DESC LIMIT 15")
    pairs = q("SELECT na.label AS a, e.rel, nb.label AS b FROM edges e JOIN nodes na ON na.id = e.a "
              "JOIN nodes nb ON nb.id = e.b WHERE e.first_seen >= now() - interval '1 day' LIMIT 10")
    rep = {"id": rid, "generated": now_iso(), "newThreats": new, "criticalAlerts": alerts, "newRelationships": rels,
           "critical": crit, "relationships": pairs,
           "sources": ["CISA KEV", "NVD", "MITRE ATT&CK", "abuse.ch Feodo Tracker"]}
    q("INSERT INTO reports (id, data) VALUES (%s, %s) ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data", (rid, Jsonb(rep)))
    return rep
