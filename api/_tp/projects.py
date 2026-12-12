"""Project watchlist, language-based CVE exploitation matching, remediation & email alerts."""
import json
import os
import re
import smtplib
import urllib.request
from email.message import EmailMessage

from .tp_common import log, q

LANGUAGES = {
    "Python": {
        "keywords": ["python", "pip", "pypi", "django", "flask", "fastapi", "psycopg", "requests",
                     "urllib3", "jinja", "pillow", "numpy", "cryptography", "werkzeug", "aiohttp"],
        "fix": "Run `pip list --outdated` or `pip-audit`, upgrade affected packages in requirements.txt, and redeploy."
    },
    "JavaScript / Node.js": {
        "keywords": ["javascript", "node.js", "nodejs", "npm", "express", "react", "next.js", "nextjs",
                     "vue", "angular", "webpack", "lodash", "axios", "electron", "v8"],
        "fix": "Run `npm audit fix` (or `yarn audit`), update package-lock.json / yarn.lock, and rebuild."
    },
    "Java": {
        "keywords": ["java", "spring", "maven", "gradle", "log4j", "tomcat", "jackson", "struts",
                     "hibernate", "jenkins", "jdk", "jvm"],
        "fix": "Bump vulnerable artifacts in pom.xml or build.gradle, run OWASP Dependency-Check, and redeploy."
    },
    "Go": {
        "keywords": ["golang", "go ", "gin", "grpc", "kubernetes", "docker", "containerd", "runc", "prometheus"],
        "fix": "Run `go get -u ./... && go mod tidy`, verify with `govulncheck ./...`, and rebuild binaries."
    },
    "PHP": {
        "keywords": ["php", "laravel", "symfony", "wordpress", "drupal", "composer", "phpmyadmin"],
        "fix": "Run `composer audit` and `composer update` to pull patched vendor packages."
    },
    "Ruby": {
        "keywords": ["ruby", "rails", "rubygems", "bundler", "puma", "sidekiq"],
        "fix": "Run `bundle audit check --update` and `bundle update` for affected gems in Gemfile.lock."
    },
    "C# / .NET": {
        "keywords": [".net", "asp.net", "dotnet", "nuget", "microsoft.aspnetcore", "entityframework"],
        "fix": "Run `dotnet list package --vulnerable` and update vulnerable NuGet packages."
    },
    "Rust": {
        "keywords": ["rust", "cargo", "crates.io", "tokio", "actix", "hyper"],
        "fix": "Run `cargo audit` and `cargo update` to pull patched crate versions."
    },
    "C / C++": {
        "keywords": ["openssl", "glibc", "curl", "libcurl", "zlib", "libxml", "ffmpeg", "sqlite", "nginx", "apache http"],
        "fix": "Apply OS/vendor security patches (apt/yum/apk) and recompile/restart linked services."
    },
    "Cloud / Containers": {
        "keywords": ["docker", "kubernetes", "k8s", "helm", "terraform", "nginx", "envoy", "istio", "linux kernel"],
        "fix": "Rebuild container base images with patched layers, update orchestrator nodes, and rotate secrets."
    },
}

EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[A-Za-z]{2,24}$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
  id bigserial PRIMARY KEY,
  user_id bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name text NOT NULL,
  language text NOT NULL,
  packages text NOT NULL DEFAULT '',
  notify_email text NOT NULL DEFAULT '',
  created timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS projects_user ON projects (user_id, created DESC);

CREATE TABLE IF NOT EXISTS email_alerts (
  id bigserial PRIMARY KEY,
  user_id bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  project_id bigint NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  cve_id text NOT NULL,
  recipient text NOT NULL,
  subject text NOT NULL,
  body text NOT NULL,
  status text NOT NULL,
  sent_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (project_id, cve_id)
);
CREATE INDEX IF NOT EXISTS email_alerts_user ON email_alerts (user_id, sent_at DESC);
"""
_ready = False


def ensure_schema():
    global _ready
    if not _ready:
        q(SCHEMA)
        _ready = True


def _clean(val, limit=120):
    return re.sub(r"[\x00-\x1f<>]", "", str(val or "")).strip()[:limit]


def sources_for(cve_id, is_kev=False):
    """Authoritative external sources where users can inspect this CVE."""
    srcs = [
        {"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}"},
        {"name": "MITRE CVE", "url": f"https://cve.mitre.org/cgi-bin/cvename.cgi?name={cve_id}"},
        {"name": "GitHub Advisories", "url": f"https://github.com/advisories?query={cve_id}"},
    ]
    if is_kev:
        srcs.insert(1, {"name": "CISA KEV", "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"})
    return srcs


def remediation_for(cve, language):
    """Build actionable 'how to fix' steps for a matched CVE and project language."""
    steps = []
    if cve.get("requiredAction"):
        steps.append(f"Vendor / CISA action: {cve['requiredAction']}")
    elif cve.get("kev"):
        due = cve.get("dueDate") or "as soon as possible"
        steps.append(f"Active exploitation (CISA KEV): Apply vendor patch or mitigation before {due}.")
    lang_info = LANGUAGES.get(language) or {}
    if lang_info.get("fix"):
        steps.append(lang_info["fix"])
    steps.append("Verify the patched version in staging, check logs for IOCs, and deploy to production.")
    return " ".join(steps)


def _match_terms(project):
    lang = LANGUAGES.get(project["language"]) or {}
    terms = list(lang.get("keywords", []))
    extra = [p.strip().lower() for p in (project.get("packages") or "").split(",") if len(p.strip()) >= 2]
    terms.extend(extra)
    return list(dict.fromkeys(terms))


def _matches_cve(terms, cve_row):
    props = cve_row.get("props") or {}
    hay = " ".join([
        cve_row.get("id") or "",
        cve_row.get("label") or "",
        props.get("kevName") or "",
        props.get("description") or "",
    ]).lower()
    matched = []
    for t in terms:
        if len(t) <= 3:
            if re.search(r"(?<![a-z0-9])" + re.escape(t.strip()) + r"(?![a-z0-9])", hay):
                matched.append(t.strip())
        elif t in hay:
            matched.append(t)
    return matched


def _deliver_email(recipient, subject, body):
    """Send email via SMTP or Resend if configured; otherwise record as logged."""
    smtp_host = os.environ.get("SMTP_HOST", "").strip()
    smtp_user = os.environ.get("SMTP_USER", "").strip()
    smtp_pass = os.environ.get("SMTP_PASS", "").strip()
    smtp_from = os.environ.get("SMTP_FROM", smtp_user or "alerts@threatpulse.local").strip()
    if smtp_host:
        port = int(os.environ.get("SMTP_PORT", "587"))
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = smtp_from
        msg["To"] = recipient
        msg.set_content(body)
        try:
            if port == 465:
                with smtplib.SMTP_SSL(smtp_host, port, timeout=15) as s:
                    if smtp_user:
                        s.login(smtp_user, smtp_pass)
                    s.send_message(msg)
            else:
                with smtplib.SMTP(smtp_host, port, timeout=15) as s:
                    s.starttls()
                    if smtp_user:
                        s.login(smtp_user, smtp_pass)
                    s.send_message(msg)
            return "sent (SMTP)"
        except Exception as e:
            log("smtp send failed", error=str(e)[:200])
            return f"failed ({str(e)[:80]})"

    resend_key = os.environ.get("RESEND_API_KEY", "").strip()
    if resend_key:
        try:
            payload = json.dumps({"from": smtp_from, "to": [recipient], "subject": subject, "text": body}).encode()
            req = urllib.request.Request(
                "https://api.resend.com/emails",
                data=payload,
                headers={"Authorization": f"Bearer {resend_key}", "Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=15):
                pass
            return "sent (Resend)"
        except Exception as e:
            log("resend failed", error=str(e)[:200])
            return f"failed ({str(e)[:80]})"

    return "queued (set SMTP_HOST or RESEND_API_KEY for live delivery)"


def _trigger_email(user_id, project, finding):
    recipient = project.get("notify_email") or ""
    if not recipient:
        return None
    existing = q("SELECT id FROM email_alerts WHERE project_id = %s AND cve_id = %s",
                 (project["id"], finding["cveId"]))
    if existing:
        return None
    subject = f"[ThreatPulse] Exploitation Alert: {finding['cveId']} affects {project['name']} ({project['language']})"
    src_lines = "\n".join(f"- {s['name']}: {s['url']}" for s in finding["sources"])
    body = (
        f"ThreatPulse detected a matching vulnerability / exploitation risk.\n\n"
        f"Project: {project['name']}\n"
        f"Language / Stack: {project['language']}\n"
        f"CVE: {finding['cveId']} (Severity: {finding['sev'].upper()})\n"
        f"Active Exploitation (CISA KEV): {'YES' if finding['kev'] else 'No (Critical/High NVD)'}\n"
        f"Matched Terms: {', '.join(finding['matched'])}\n\n"
        f"Summary:\n{finding['description']}\n\n"
        f"How to Fix:\n{finding['howToFix']}\n\n"
        f"CVE Sources:\n{src_lines}\n"
    )
    status = _deliver_email(recipient, subject, body)
    q("""INSERT INTO email_alerts (user_id, project_id, cve_id, recipient, subject, body, status)
         VALUES (%s, %s, %s, %s, %s, %s, %s) ON CONFLICT (project_id, cve_id) DO NOTHING""",
      (user_id, project["id"], finding["cveId"], recipient, subject, body, status))
    return {"cveId": finding["cveId"], "recipient": recipient, "status": status}


def list_projects(user, trigger_emails=False):
    ensure_schema()
    projs = q("SELECT id, name, language, packages, notify_email, created FROM projects "
              "WHERE user_id = %s ORDER BY created DESC", (user["id"],))
    cves = q("""SELECT id, label, sev, source, props FROM nodes
                WHERE type = 'cve' AND ((props->>'kev')::boolean IS TRUE OR sev IN ('critical', 'high'))
                ORDER BY coalesce(props->>'kevDate', props->>'published') DESC NULLS LAST LIMIT 500""")
    findings = []
    triggered = []
    for p in projs:
        terms = _match_terms(p)
        p_findings = []
        for c in cves:
            matched = _matches_cve(terms, c)
            if not matched:
                continue
            props = c.get("props") or {}
            is_kev = bool(props.get("kev"))
            exploited = is_kev or props.get("ransomware") == "Known" or c.get("sev") == "critical"
            item = {
                "projectId": p["id"],
                "projectName": p["name"],
                "language": p["language"],
                "cveId": c["id"],
                "sev": c.get("sev") or "high",
                "kev": is_kev,
                "exploited": exploited,
                "cvss": props.get("cvss"),
                "matched": matched[:5],
                "description": (props.get("description") or props.get("kevName") or c["id"])[:280],
                "howToFix": remediation_for(props, p["language"]),
                "sources": sources_for(c["id"], is_kev),
                "published": props.get("published") or props.get("kevDate") or "",
            }
            p_findings.append(item)
            if trigger_emails and exploited:
                res = _trigger_email(user["id"], p, item)
                if res:
                    triggered.append(res)
            if len(p_findings) >= 25:
                break
        findings.extend(p_findings)

    emails = q("""SELECT e.id, e.project_id, p.name AS project_name, e.cve_id, e.recipient, e.subject, e.body, e.status, e.sent_at
                  FROM email_alerts e JOIN projects p ON p.id = e.project_id
                  WHERE e.user_id = %s ORDER BY e.sent_at DESC LIMIT 50""", (user["id"],))
    return {
        "languages": list(LANGUAGES.keys()),
        "projects": [{**p, "created": p["created"].strftime("%Y-%m-%d") if hasattr(p["created"], "strftime") else p["created"]}
                     for p in projs],
        "findings": findings,
        "emails": [{**em, "sent_at": em["sent_at"].strftime("%Y-%m-%dT%H:%M:%SZ") if hasattr(em["sent_at"], "strftime") else em["sent_at"]}
                   for em in emails],
        "triggered": triggered,
    }


def add_project(user, body):
    ensure_schema()
    name = _clean(body.get("name"), 80)
    language = _clean(body.get("language"), 40)
    packages = _clean(body.get("packages"), 240)
    notify_email = _clean(body.get("notifyEmail") or user["email"], 190).lower()
    if not name:
        raise ValueError("Project name is required.")
    if language not in LANGUAGES:
        raise ValueError("Select a valid language.")
    if notify_email and not EMAIL_RE.match(notify_email):
        raise ValueError("Enter a valid notification email.")
    rows = q("""INSERT INTO projects (user_id, name, language, packages, notify_email)
                VALUES (%s, %s, %s, %s, %s) RETURNING id, name, language, packages, notify_email, created""",
             (user["id"], name, language, packages, notify_email))
    # Immediately scan & trigger email alerts for the new project
    return list_projects(user, trigger_emails=True) | {"added": rows[0]["id"]}


def delete_project(user, body):
    ensure_schema()
    pid = int(body.get("id") or 0)
    if pid <= 0:
        raise ValueError("Invalid project id.")
    q("DELETE FROM projects WHERE id = %s AND user_id = %s", (pid, user["id"]))
    return list_projects(user, trigger_emails=False)
