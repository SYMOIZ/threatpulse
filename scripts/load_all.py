"""Load every feed once into the database at DATABASE_URL, then build today's report.

Usage: DATABASE_URL=postgresql://... python scripts/load_all.py [kev attack feodo nvd report]
Same code path as the Vercel Cron routes (api/_tp/store.py).
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "api"))
from _tp.store import make_report, run_source  # noqa: E402
from _tp.tp_common import q  # noqa: E402

jobs = sys.argv[1:] or ["kev", "attack", "feodo", "nvd", "report"]
for job in jobs:
    t0 = time.time()
    try:
        res = make_report() if job == "report" else run_source(job)
        brief = {k: res[k] for k in ("nodes", "edges", "alerts", "newThreats", "criticalAlerts") if k in res}
        print(f"{job:7} OK   {time.time() - t0:5.1f}s {json.dumps(brief)}", flush=True)
    except Exception as e:
        print(f"{job:7} FAIL {time.time() - t0:5.1f}s {str(e)[:200]}", flush=True)

counts = q("""SELECT (SELECT count(*) FROM nodes) AS nodes, (SELECT count(*) FROM edges) AS edges,
                     (SELECT count(*) FROM nodes WHERE type='cve') AS cves,
                     (SELECT count(*) FROM nodes WHERE type='cve' AND (props->>'kev')::boolean IS TRUE) AS kev,
                     (SELECT count(*) FROM nodes WHERE type='technique') AS techniques,
                     (SELECT count(*) FROM nodes WHERE type='ip') AS ips,
                     (SELECT count(*) FROM alerts) AS alerts""")[0]
print("counts", json.dumps(counts))
