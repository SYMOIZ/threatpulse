"""Unit tests for project watchlist, exploitation matching, remediation, sources, and email triggers."""
import os
import sys
import types
import unittest
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "api"))
if "psycopg" not in sys.modules:
    fake = types.ModuleType("psycopg")
    fake.rows = types.SimpleNamespace(dict_row=None)
    fake.types = types.ModuleType("psycopg.types")
    fake.types.json = types.ModuleType("psycopg.types.json")
    fake.types.json.Jsonb = lambda x: x
    sys.modules.update({"psycopg": fake, "psycopg.types": fake.types, "psycopg.types.json": fake.types.json})

from _tp import projects  # noqa: E402


class FakeProjDB:
    def __init__(self):
        self.calls = []
        self.projects = [
            {"id": 1, "name": "Billing API", "language": "Python", "packages": "django, psycopg",
             "notify_email": "sec@example.com", "created": datetime(2026, 12, 12, tzinfo=timezone.utc)}
        ]
        self.emails = []

    def __call__(self, sql, params=None):
        self.calls.append((sql, params))
        if "CREATE TABLE IF NOT EXISTS projects" in sql:
            return []
        if "FROM projects WHERE user_id" in sql:
            return self.projects
        if "FROM nodes" in sql and "type = 'cve'" in sql:
            return [
                {
                    "id": "CVE-2026-9001",
                    "label": "CVE-2026-9001",
                    "sev": "critical",
                    "source": "CISA KEV",
                    "props": {
                        "kev": True,
                        "kevDate": "2026-12-10",
                        "dueDate": "2026-12-24",
                        "requiredAction": "Upgrade Django to 5.1.4 immediately.",
                        "description": "Remote code execution in Django ORM query parser.",
                    },
                }
            ]
        if "SELECT id FROM email_alerts" in sql:
            return []
        if "INSERT INTO email_alerts" in sql:
            self.emails.append(params)
            return []
        if "FROM email_alerts e JOIN projects p" in sql:
            return [
                {
                    "id": 10, "project_id": 1, "project_name": "Billing API",
                    "cve_id": "CVE-2026-9001", "recipient": "sec@example.com",
                    "subject": "[ThreatPulse] Exploitation Alert: CVE-2026-9001",
                    "body": "...", "status": "queued",
                    "sent_at": datetime(2026, 12, 12, tzinfo=timezone.utc),
                }
            ]
        if "INSERT INTO projects" in sql:
            return [{"id": 2, "name": params[1], "language": params[2], "packages": params[3],
                     "notify_email": params[4], "created": datetime(2026, 12, 12, tzinfo=timezone.utc)}]
        return []


class ProjectsTest(unittest.TestCase):
    def setUp(self):
        self.db = FakeProjDB()
        projects._ready = False
        projects.q = self.db
        self.user = {"id": 42, "email": "sec@example.com", "name": "Sec"}

    def test_scan_matches_language_and_triggers_email_with_fix_and_sources(self):
        res = projects.list_projects(self.user, trigger_emails=True)
        self.assertEqual(len(res["projects"]), 1)
        self.assertEqual(len(res["findings"]), 1)
        f = res["findings"][0]
        self.assertEqual(f["cveId"], "CVE-2026-9001")
        self.assertTrue(f["exploited"])
        self.assertIn("Upgrade Django to 5.1.4", f["howToFix"])
        src_names = {s["name"] for s in f["sources"]}
        self.assertEqual(src_names, {"NVD", "CISA KEV", "MITRE CVE", "GitHub Advisories"})
        self.assertEqual(len(res["triggered"]), 1)
        self.assertEqual(len(self.db.emails), 1)

    def test_add_project_validation(self):
        with self.assertRaises(ValueError):
            projects.add_project(self.user, {"name": "", "language": "Python"})
        with self.assertRaises(ValueError):
            projects.add_project(self.user, {"name": "App", "language": "Brainfuck"})


if __name__ == "__main__":
    unittest.main()
