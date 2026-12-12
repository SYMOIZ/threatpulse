"""Run from the repo root: python -I -m unittest discover -s tests. No database needed: q() is faked."""
import os
import sys
import types
import unittest
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "api"))
if "psycopg" not in sys.modules:  # allow running without psycopg installed
    fake = types.ModuleType("psycopg")
    fake.rows = types.SimpleNamespace(dict_row=None)
    fake.types = types.ModuleType("psycopg.types")
    fake.types.json = types.ModuleType("psycopg.types.json")
    fake.types.json.Jsonb = lambda x: x
    sys.modules.update({"psycopg": fake, "psycopg.types": fake.types, "psycopg.types.json": fake.types.json})

import index  # noqa: E402

NOW = datetime(2026, 12, 3, tzinfo=timezone.utc)


def row(id_, type_="cve", sev="critical", **props):
    return {"id": id_, "type": type_, "label": id_, "sev": sev, "source": "NVD", "props": props,
            "first_seen": NOW, "updated": NOW, "rel": "uses", "outgoing": True}


class FakeDB:
    def __init__(self):
        self.calls = []

    def __call__(self, sql, params=None):
        self.calls.append((sql, params))
        if "count(*)" in sql and "new24h" in sql:
            return [{"new24h": 5, "cves": 3, "relationships": 7, "alerts24h": 1}]
        if "FROM edges e JOIN nodes n" in sql:
            return [row("T1059", "technique", "medium"), row("CWE-79", "weakness", "low")]
        if "SELECT id FROM nodes WHERE type = 'cve' AND sev = 'critical' AND" in sql:
            return [{"id": "CVE-2026-0001"}]
        if "WHERE id = %s" in sql:
            return [row(params[0])] if params[0].startswith("CVE-2026") else []
        return [row("CVE-2026-0001", kev=True, published="2026-12-01")]


class Api(unittest.TestCase):
    def setUp(self):
        self.db = FakeDB()
        index.q = self.db

    def get(self, path):
        try:
            return index.dispatch(path)
        except index.HttpError as e:
            return e.code, {"error": e.msg}

    def test_routes_return_portal_shape(self):
        code, body = self.get("/api/v1/cves?limit=50")
        self.assertEqual(code, 200)
        self.assertEqual(body["items"][0]["id"], "CVE-2026-0001")
        self.assertTrue(body["items"][0]["kev"])  # props flattened to top level
        self.assertEqual(self.get("/api/v1/stats")[1]["cves"], 3)

    def test_graph_default_seed_and_shape(self):
        code, body = self.get("/api/v1/graph?depth=2")
        self.assertEqual(code, 200)
        self.assertEqual(body["center"], "CVE-2026-0001")
        self.assertGreater(len(body["nodes"]), 1)
        self.assertTrue(all({"a", "b", "rel"} <= set(e) for e in body["edges"]))
        keys = [(min(e["a"], e["b"]), max(e["a"], e["b"]), e["rel"]) for e in body["edges"]]
        self.assertEqual(len(keys), len(set(keys)))  # no edge listed twice

    def test_graph_unknown_id_is_200_empty(self):
        code, body = self.get("/api/v1/graph?id=CVE-1999-0000")
        self.assertEqual(code, 200)
        self.assertEqual(body["nodes"], [])
        self.assertIn("not in the graph", body["message"])

    def test_validation(self):
        self.assertEqual(self.get("/api/v1/search?type=evil&q=ab")[0], 400)
        self.assertEqual(self.get("/api/v1/graph?id=a%7D)-[r]-(b")[0], 400)
        self.assertEqual(self.get("/api/v1/cves?severity=nope")[0], 400)
        self.assertEqual(self.get("/api/v1/reports/../../x")[0], 404)
        self.assertEqual(self.get("/api/v1/search?q=a")[1]["message"], "Type at least 2 characters.")

    def test_queries_are_parameterised(self):
        self.get("/api/v1/search?type=ip&q=162.243' OR 1=1 --")
        sql, params = self.db.calls[-1]
        self.assertNotIn("162.243", sql)
        self.assertIn("162.243' or 1=1 --%", params)


if __name__ == "__main__":
    unittest.main()
