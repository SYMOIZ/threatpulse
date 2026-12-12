# ThreatPulse

**Automated cyber threat intelligence platform.** ThreatPulse collects CISA KEV, NVD, MITRE ATT&CK and
abuse.ch Feodo Tracker on a schedule, links related threats into a graph (CVE → weakness → product,
threat group → malware → technique, C2 IP → malware), and serves it all through one portal and one API.

**Live app:** https://threatpulse-flax.vercel.app (create a free account on the sign-up screen)

## Screenshots

| Sign up | Dashboard |
|---|---|
| ![Sign up](docs/screenshots/01-sign-up.jpg) | ![Dashboard](docs/screenshots/02-dashboard.jpg) |

| CVE tracker | Threat graph |
|---|---|
| ![CVE tracker](docs/screenshots/03-cve-tracker.jpg) | ![Threat graph](docs/screenshots/04-threat-graph.jpg) |

| Search | Analytics |
|---|---|
| ![Search](docs/screenshots/05-search.jpg) | ![Analytics](docs/screenshots/06-analytics.jpg) |

| Reports | |
|---|---|
| ![Reports](docs/screenshots/07-reports.jpg) | |

Screenshots show real data: 10,182 graph nodes and 26,334 relationships loaded from the four live feeds on 2026-12-03.

## Features

1. **Automated collection**: Vercel Cron pulls each feed daily (Hobby plan limit); status per source on the dashboard.
2. **CVE tracker**: newest CVEs with CVSS severity, CISA KEV flag, due date and ransomware use.
3. **Critical alerts**: raised when a CVE is added to KEV, a new CVE has CVSS ≥ 9.0, or a botnet C2 server is online.
4. **Threat graph**: interactive neighbourhood view (depth 1–2, capped at 100 nodes); click a node to expand it.
5. **Search**: CVE IDs, IPs, domains and malware names (prefix match on indexed columns).
6. **Analytics**: new CVEs per day by severity, records by type and by source.
7. **Reports**: a daily report of new threats, critical items and new relationships.
8. **Accounts**: sign up / sign in; every API call requires a session.
9. **Projects & stack watchlist**: add multiple projects with their languages/packages; triggers email alerts on exploitation with remediation steps and CVE sources.

## Stack

| Part | Runs on |
|---|---|
| Portal (`public/`) | Vercel static hosting |
| API, auth and ingestion (`api/index.py`) | Vercel Functions (Python) |
| Graph, users, alerts, reports | Neon Postgres (Vercel Marketplace) |
| Schedules | Vercel Cron (`vercel.json`) |

## API

All `GET` unless noted. Every `/api/v1` route needs a signed-in session cookie.

| Route | Returns |
|---|---|
| `POST /api/auth/signup`, `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me` | Account and session |
| `/api/v1/stats`, `/api/v1/feed`, `/api/v1/collection/status` | Dashboard |
| `/api/v1/cves?kev=&severity=&since=&q=&limit=&offset=`, `/api/v1/cves/{id}` | CVE tracker |
| `/api/v1/alerts` | Critical alerts |
| `/api/v1/graph?id=&depth=1\|2`, `/api/v1/nodes?id=` | Threat graph (no `id` = newest critical KEV CVE) |
| `/api/v1/search?q=&type=cve\|ip\|domain\|malware\|all` | Search |
| `/api/v1/analytics/trends?days=` | Analytics |
| `/api/v1/reports`, `/api/v1/reports/{id}` | Reports |
| `GET/POST /api/v1/projects`, `POST /api/v1/projects/scan`, `POST /api/v1/projects/delete` | Project watchlist, exploitation findings, email alerts |
| `/api/cron/kev\|attack\|feodo\|nvd\|report` | Collection runs (Vercel Cron, or a signed-in user) |

## Deploy your own

1. Fork this repo and import it in Vercel.
2. In the project's **Storage** tab, connect a **Neon** database. It sets `DATABASE_URL`. Tables are created automatically.
3. Recommended: set `CRON_SECRET` (any long random string) so only Vercel Cron can start scheduled runs.
4. Optional: set `NVD_API_KEY` for higher NVD rate limits.
5. Redeploy, sign up, then open `/api/cron/kev`, `/api/cron/attack`, `/api/cron/feodo`, `/api/cron/nvd`
   and `/api/cron/report` once while signed in to load data immediately.


## Deploy to Firebase + Google Cloud (CLI)

1. Authenticate both CLIs:
   ```bash
   gcloud auth login
   npx firebase-tools login
   ```
2. Update `.firebaserc` with your GCP/Firebase project ID, then deploy Cloud Run (`threatpulse-api`) + Firebase Hosting (`public/`):
   ```powershell
   $env:DATABASE_URL="postgresql://user:pass@host:5432/threatpulse"
   ./scripts/deploy_firebase_gcp.ps1 -ProjectId "your-gcp-project-id"
   ```
   (On Linux/macOS, run `./scripts/deploy_firebase_gcp.sh your-gcp-project-id`.)
3. Optional email delivery env vars on Cloud Run / Vercel: `SMTP_HOST`, `SMTP_PORT` (default `587`), `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM`, or `RESEND_API_KEY`.

## Run locally

```bash
pip install "psycopg[binary]>=3.2,<4"
export DATABASE_URL=postgresql://user:pass@localhost:5432/threatpulse
python scripts/load_all.py          # fetch all feeds once
python dev_server.py 3000           # http://localhost:3000
python -m unittest discover -s tests
```

## Security

- Passwords hashed with scrypt; sessions are random tokens in HttpOnly, Secure, SameSite=Lax cookies (only a hash is stored).
- 10 failed sign-ins lock an account for 15 minutes. Auth endpoints accept JSON only.
- Every SQL query is parameterised; inputs are allow-listed and length-limited.
- Feed text is stored as plain text and never rendered as HTML; a Content-Security-Policy is set.
- NVD: incremental by last-modified date with a 6-second pause between pages; a KEV reload never overwrites NVD's severity.

## Data sources

[CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) ·
[NVD](https://nvd.nist.gov/developers) ·
[MITRE ATT&CK](https://github.com/mitre-attack/attack-stix-data) ·
[abuse.ch Feodo Tracker](https://feodotracker.abuse.ch/) (CC0)
