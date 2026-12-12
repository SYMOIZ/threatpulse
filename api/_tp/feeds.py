"""Feed parsers: fetch one source, validate it, return normalised nodes, edges and alert candidates."""
import json
import os
import re
import time
from datetime import datetime, timedelta, timezone



from .tp_common import (http_get, log, now_iso, s3_get_json, s3_put_bytes, s3_put_json,
                       severity_from_cvss, write_status)

SOURCE = os.environ.get("SOURCE", "")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
ATTACK_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"


def _s(v, n=500):
    """Plain text only, length-limited. Feeds are untrusted."""
    return re.sub(r"[\x00-\x1f<>]", " ", str(v or ""))[:n]


URL_RE = re.compile(r"^https?://[^\s<>\"']{4,500}$")


def _urls(text):
    """http(s) links only; anything else (javascript:, data:, ...) is dropped."""
    return [u for u in re.split(r"[;\s]+", str(text or "")) if URL_RE.match(u)][:10]


def nvd_affected(c):
    """From NVD configurations: affected products and, where NVD states a range, the first fixed version."""
    products, fixes = [], []
    for conf in c.get("configurations") or []:
        for n in conf.get("nodes") or []:
            for m in n.get("cpeMatch") or []:
                if not m.get("vulnerable"):
                    continue
                parts = str(m.get("criteria", "")).split(":")
                if len(parts) < 6:
                    continue
                vendor, product, version = parts[3], parts[4], parts[5]
                name = f"{vendor} {product}".replace("_", " ")
                if name not in products:
                    products.append(name)
                fixed, last_bad = m.get("versionEndExcluding"), m.get("versionEndIncluding")
                if fixed:
                    fixes.append({"product": name, "upgradeTo": _s(fixed, 40)})
                elif last_bad:
                    fixes.append({"product": name, "upgradeTo": "later than " + _s(last_bad, 40)})
                elif version not in ("*", "-", ""):
                    fixes.append({"product": name, "affectedVersion": _s(version, 40)})
    seen, uniq = set(), []
    for f in fixes:
        k = (f["product"], f.get("upgradeTo") or f.get("affectedVersion"))
        if k not in seen:
            seen.add(k)
            uniq.append(f)
    return products[:30], uniq[:15]


def nvd_references(c):
    """Patch, vendor-advisory and mitigation links first, then other references."""
    refs = []
    for r in c.get("references") or []:
        url = str(r.get("url", ""))
        if URL_RE.match(url):
            refs.append({"url": url, "tags": [_s(t, 40) for t in (r.get("tags") or [])][:4]})
    rank = lambda r: 0 if {"Patch", "Vendor Advisory", "Mitigation"} & set(r["tags"]) else 1
    return sorted(refs, key=rank)[:12]


def node(t, id_, label, sev, source, **props):
    return {"t": t, "id": id_, "label": _s(label, 200), "sev": sev, "source": source, **props}


def edge(a, b, rel):
    return {"a": a, "b": b, "rel": rel}


# ---------------------------------------------------------------- sources
def fetch_kev(stamp):
    raw = http_get(KEV_URL)
    s3_put_bytes(f"raw/kev/{stamp[:10]}/{stamp}.json", raw)
    data = json.loads(raw)
    if not isinstance(data.get("vulnerabilities"), list):
        raise ValueError("KEV schema: vulnerabilities missing")
    nodes, edges, alerts = [], [], []
    recent = (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%d")
    for v in data["vulnerabilities"]:
        cid = v.get("cveID", "")
        if not CVE_RE.match(cid):
            continue
        nodes.append(node("cve", cid, cid, "high", "CISA KEV", kev=True, kevDate=_s(v.get("dateAdded"), 10),
                          dueDate=_s(v.get("dueDate"), 10), ransomware=_s(v.get("knownRansomwareCampaignUse"), 20),
                          kevName=_s(v.get("vulnerabilityName"), 300), requiredAction=_s(v.get("requiredAction"), 400), description=_s(v.get("shortDescription"))))
        vendor, product = _s(v.get("vendorProject"), 80), _s(v.get("product"), 80)
        if vendor:
            pid = "prod:" + (vendor + "/" + product).lower()
            nodes.append(node("product", pid, f"{vendor} {product}".strip(), "low", "CISA KEV"))
            edges.append(edge(cid, pid, "affects"))
        for cwe in v.get("cwes") or []:
            if re.match(r"^CWE-\d+$", str(cwe)):
                nodes.append(node("weakness", cwe, cwe, "low", "CISA KEV"))
                edges.append(edge(cid, cwe, "has weakness"))
        if (v.get("dateAdded") or "") >= recent:
            alerts.append({"key": "kev:" + cid, "sev": "critical", "title": f"{cid} added to CISA KEV",
                           "related": _s(v.get("vulnerabilityName"), 200), "node": cid, "source": "CISA KEV"})
    return nodes, edges, alerts


def nvd_key():
    """Optional NVD API key from the NVD_API_KEY environment variable (Vercel encrypted env)."""
    return os.environ.get("NVD_API_KEY") or None


def fetch_nvd(stamp):
    st = s3_get_json("status/nvd.json", {}) or {}
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=int(os.environ.get("NVD_FIRST_DAYS", "3")))
    if st.get("lastWindowEnd"):
        start = max(start - timedelta(days=30), datetime.fromisoformat(st["lastWindowEnd"].replace("Z", "+00:00")) - timedelta(hours=1))
    fmt = lambda d: d.strftime("%Y-%m-%dT%H:%M:%S.000")
    key = nvd_key()
    headers = {"apiKey": key} if key else {}
    nodes, edges, alerts, idx, page = [], [], [], 0, 0
    recent = (end - timedelta(days=2)).strftime("%Y-%m-%d")
    deadline = time.time() + 600
    while time.time() < deadline:
        url = f"{NVD_URL}?lastModStartDate={fmt(start)}&lastModEndDate={fmt(end)}&startIndex={idx}&resultsPerPage=2000"
        raw = http_get(url, headers, timeout=120)
        s3_put_bytes(f"raw/nvd/{stamp[:10]}/{stamp}-p{page}.json", raw)
        data = json.loads(raw)
        vulns = data.get("vulnerabilities")
        if not isinstance(vulns, list):
            raise ValueError("NVD schema: vulnerabilities missing")
        for item in vulns:
            c = item.get("cve") or {}
            cid = c.get("id", "")
            if not CVE_RE.match(cid) or c.get("vulnStatus") == "Rejected":
                continue
            desc = next((d.get("value") for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
            score = None
            m = c.get("metrics") or {}
            for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if m.get(k):
                    try:
                        score = float(m[k][0]["cvssData"]["baseScore"])
                    except Exception:
                        pass
                    break
            sev = severity_from_cvss(score)
            pub = _s(c.get("published"), 10)
            products, fixes = nvd_affected(c)
            nodes.append(node("cve", cid, cid, sev, "NVD", description=_s(desc), cvss=score, published=pub,
                              lastModified=_s(c.get("lastModified"), 19), products=products, fixes=fixes,
                              references=nvd_references(c)))
            for w in c.get("weaknesses") or []:
                for d in w.get("description") or []:
                    cwe = d.get("value", "")
                    if re.match(r"^CWE-\d+$", cwe):
                        nodes.append(node("weakness", cwe, cwe, "low", "NVD"))
                        edges.append(edge(cid, cwe, "has weakness"))
            if score is not None and score >= 9.0 and pub >= recent:
                alerts.append({"key": "nvd:" + cid, "sev": "critical", "title": f"{cid} published with CVSS {score}",
                               "related": _s(desc, 200), "node": cid, "source": "NVD"})
        total = int(data.get("totalResults", 0))
        idx += int(data.get("resultsPerPage", 0)) or 2000
        page += 1
        if idx >= total:
            break
        time.sleep(6)  # NVD guidance: pause between requests
    write_status("nvd", lastWindowEnd=end.strftime("%Y-%m-%dT%H:%M:%SZ"))
    return nodes, edges, alerts


def fetch_attack(stamp):
    raw = http_get(ATTACK_URL, timeout=240)
    data = json.loads(raw)
    objs = data.get("objects")
    if not isinstance(objs, list):
        raise ValueError("ATT&CK schema: objects missing")
    version = next((o.get("x_mitre_version") for o in objs if o.get("type") == "x-mitre-collection"), "")
    prev = s3_get_json("status/attack.json", {}) or {}
    s3_put_bytes(f"raw/attack/{stamp[:10]}/{stamp}.json", raw)
    if prev.get("version") == version and prev.get("ok") and not os.environ.get("FORCE"):
        log("attack unchanged", version=version)
        return [], [], []
    write_status("attack", version=version)
    ids, nodes, edges = {}, [], []
    for o in objs:
        if o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        ext = next((r.get("external_id") for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
        if not ext:
            continue
        t = o.get("type")
        if t == "intrusion-set":
            nodes.append(node("threat", ext, o.get("name"), "high", "MITRE ATT&CK", description=_s(o.get("description"), 400),
                              aliases=_s(", ".join(o.get("aliases") or []), 300)))
        elif t in ("malware", "tool"):
            nodes.append(node("malware", ext, o.get("name"), "high" if t == "malware" else "medium", "MITRE ATT&CK",
                              description=_s(o.get("description"), 400), kind=t, nameKey=(o.get("name") or "").lower()))
        elif t == "attack-pattern":
            tactics = ", ".join(p.get("phase_name", "") for p in o.get("kill_chain_phases", []))
            nodes.append(node("technique", ext, f"{ext} {o.get('name')}", "medium", "MITRE ATT&CK",
                              description=_s(o.get("description"), 400), tactic=_s(tactics, 200)))
        else:
            continue
        ids[o["id"]] = ext
    for o in objs:
        if o.get("type") == "relationship" and o.get("relationship_type") == "uses" and not o.get("revoked"):
            a, b = ids.get(o.get("source_ref")), ids.get(o.get("target_ref"))
            if a and b:
                edges.append(edge(a, b, "uses"))
    return nodes, edges, []


def fetch_feodo(stamp):
    raw = http_get(FEODO_URL)
    s3_put_bytes(f"raw/feodo/{stamp[:10]}/{stamp}.json", raw)
    data = json.loads(raw)
    if not isinstance(data, list):
        raise ValueError("Feodo schema: expected a list")
    nodes, edges, alerts = [], [], []
    for r in data:
        ip = str(r.get("ip_address", ""))
        if not IP_RE.match(ip):
            continue
        online = str(r.get("status", "")).lower() == "online"
        mal = _s(r.get("malware"), 60)
        nodes.append(node("ip", ip, ip, "critical" if online else "medium", "abuse.ch Feodo Tracker",
                          description=f"Botnet C2 server ({mal or 'unknown malware'}), port {r.get('port')}, {r.get('country') or ''}",
                          status=_s(r.get("status"), 20), firstSeen=_s(r.get("first_seen"), 19), lastOnline=_s(r.get("last_online"), 19)))
        if mal:
            mid = "mal:" + mal.lower()
            nodes.append(node("malware", mid, mal, "high", "abuse.ch Feodo Tracker", nameKey=mal.lower()))
            edges.append(edge(ip, mid, "command and control for"))
        host = _s(r.get("hostname"), 200)
        if host and "." in host and not IP_RE.match(host):
            did = host.lower()
            nodes.append(node("domain", did, did, "high", "abuse.ch Feodo Tracker"))
            edges.append(edge(did, ip, "resolves to"))
        if online:
            alerts.append({"key": "feodo:" + ip, "sev": "critical", "title": f"Active botnet C2 server {ip}",
                           "related": f"{mal} command and control", "node": ip, "source": "abuse.ch Feodo Tracker"})
    return nodes, edges, alerts


FETCHERS = {"kev": fetch_kev, "nvd": fetch_nvd, "attack": fetch_attack, "feodo": fetch_feodo}
