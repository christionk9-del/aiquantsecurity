#!/usr/bin/env python3
"""AQS Cyber — passive public security snapshot.

Read-only checks against publicly available information only:
  * DNS-over-HTTPS lookups (SPF, DMARC, CAA, DNSSEC)
  * One normal HTTPS GET of the homepage, unless robots.txt disallows it (TLS version, certificate, security headers)
  * One normal HTTPS GET of /robots.txt
  * One normal HTTPS GET of /.well-known/security.txt
  * Optional standard TLS handshakes on port 443 to see which TLS version and
    key-exchange group the server selects (including hybrid post-quantum X25519MLKEM768)

No port scanning, fuzzing, login attempts, or prompt-injection / AI probing.

Usage:
  python3 passive_scorecard.py cloudflare.com
  python3 passive_scorecard.py cloudflare.com --html report.html
  python3 passive_scorecard.py cloudflare.com --json
"""

from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import re
import shutil
import socket
import ssl
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
import urllib.robotparser

BRAND = "AQS Cyber"
CONTACT = "christion.kirkley@kirkcapital.biz"
UA = "AQSCyber-PublicSnapshot/1.0 (+passive public-data check)"
DOH = "https://cloudflare-dns.com/dns-query"
TIMEOUT = 12
MAX_BODY = 200_000

AI_CRAWLERS = [
    "GPTBot",
    "ClaudeBot",
    "CCBot",
    "PerplexityBot",
    "Google-Extended",
    "OAI-SearchBot",
]

DISCLAIMER = (
    "This is a passive, public-data-only snapshot. It is not an authorized penetration test, "
    "not an AI prompt-injection audit, and not a certification. It only looks at information "
    "any browser or DNS lookup can see. A missing public signal does not prove a system is insecure, "
    "and a present signal does not prove it is secure."
)


def normalize_domain(raw: str) -> str:
    value = (raw or "").strip().lower()
    value = re.sub(r"^https?://", "", value)
    value = value.split("/")[0].split("?")[0].split("#")[0]
    if "@" in value:
        value = value.split("@")[-1]
    if ":" in value and not value.startswith("["):
        value = value.split(":")[0]
    value = value.strip(".")
    if not value or len(value) > 253:
        raise ValueError("Enter a public domain name, for example company.com")
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", value):
        raise ValueError("Enter a domain name, not an IP address")
    labels = value.split(".")
    if len(labels) > 2 and labels[0] == "www":
        labels = labels[1:]
        value = ".".join(labels)
    if len(labels) < 2:
        raise ValueError("Enter a full domain name, for example company.com")
    for label in labels:
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label):
            raise ValueError("Domain contains invalid characters")
    blocked = {"localhost", "local", "internal", "lan", "home", "corp"}
    if labels[-1] in blocked or value in {"localhost"}:
        raise ValueError("Only public domain names are supported")
    return value


def doh(name: str, rtype: str, dnssec: bool = False) -> dict:
    params = {"name": name, "type": rtype}
    if dnssec:
        params["do"] = "true"
    url = DOH + "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": UA})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        payload = json.loads(resp.read().decode("utf-8", "replace"))
    # 0 = answered, 3 = name does not exist. Anything else (such as SERVFAIL) is a
    # failed lookup and must not be reported as a missing record.
    if payload.get("Status") not in (0, 3):
        raise RuntimeError(f"DNS status {payload.get('Status')}")
    return payload


def txt_records(payload: dict) -> list[str]:
    out = []
    for ans in payload.get("Answer") or []:
        if ans.get("type") == 16:
            data = str(ans.get("data") or "")
            # DoH JSON quotes TXT chunks; join quoted pieces.
            parts = re.findall(r'"([^"]*)"', data)
            out.append("".join(parts) if parts else data.strip('"'))
    return out


def tag(record: str, name: str) -> str | None:
    m = re.search(rf"(?:^|;)\s*{name}\s*=\s*([^;\s]+)", record, re.I)
    return m.group(1).lower() if m else None


def assess_spf(records: list[str]) -> tuple[float, str]:
    """Return (share of points, plain-English note)."""
    if not records:
        return 0, "No SPF record found."
    if len(records) > 1:
        return 0, "More than one SPF record found, which makes SPF fail with an error."
    record = records[0]
    m = re.search(r"\s([-~?+]?)all(?:\s|$)", record, re.I)
    if not m:
        if re.search(r"\sredirect=", record, re.I):
            return 1, "SPF record found. It points to another domain's policy."
        return 0.5, "SPF record found, but it does not say what to do with unlisted senders."
    if m.group(1) in ("-", "~"):
        return 1, f"SPF record found, ending in {m.group(1)}all."
    if m.group(1) == "?":
        return 0.5, "SPF record found, but it is neutral about unlisted senders."
    return 0, "The SPF record approves every server on the internet."


def assess_dmarc(records: list[str], inherited: bool = False) -> tuple[float, str]:
    if not records:
        return 0, "No DMARC record found."
    if len(records) > 1:
        return 0, "More than one DMARC record found, so receivers ignore them."
    policy = (tag(records[0], "sp") if inherited else None) or tag(records[0], "p")
    share = {"reject": 1, "quarantine": 0.75, "none": 0.4}.get(policy, 0.3)
    note = f"DMARC policy is {policy or 'unspecified'}."
    if policy == "none":
        note += " It monitors fake email but does not ask receivers to block it."
    pct = tag(records[0], "pct")
    if share > 0.5 and (tag(records[0], "t") == "y" or (pct and pct.isdigit() and int(pct) < 100)):
        share, note = 0.5, note + " It is in testing or covers only part of the mail."
    return share, note


def check_dns(domain: str) -> dict:
    """Each check gets share (0 to 1), or None when the lookup failed."""
    result = {"exists": True, "errors": []}

    def run(key, fn):
        try:
            result[key] = fn()
        except Exception as exc:
            result["errors"].append(f"{key} lookup failed: {exc}")
            result[key] = {"share": None, "detail": "The DNS lookup did not complete.", "records": []}

    def spf():
        records = [r for r in txt_records(doh(domain, "TXT")) if re.match(r"v=spf1(\s|$)", r, re.I)]
        share, note = assess_spf(records)
        return {"share": share, "detail": note, "records": records}

    def dmarc():
        # A subdomain without its own record uses the parent domain's policy.
        labels = domain.split(".")
        records, inherited = [], False
        for i in range(len(labels) - 1):
            name = "_dmarc." + ".".join(labels[i:])
            records = [r for r in txt_records(doh(name, "TXT")) if re.match(r"v=dmarc1\s*(;|$)", r, re.I)]
            if records:
                inherited = i > 0
                break
        share, note = assess_dmarc(records, inherited)
        return {"share": share, "detail": note, "records": records}

    def caa():
        records = [str(a.get("data") or "") for a in doh(domain, "CAA").get("Answer") or [] if a.get("type") == 257]
        return {"share": 1 if records else 0, "detail": "CAA record found." if records else "No CAA record found.", "records": records}

    def dnssec():
        payload = doh(domain, "A", dnssec=True)
        result["exists"] = payload.get("Status") != 3
        ad = bool(payload.get("AD"))
        return {"share": 1 if ad else 0, "detail": "The DNS answer was DNSSEC-authenticated." if ad else "The DNS answer was not DNSSEC-authenticated."}

    for key, fn in (("spf", spf), ("dmarc", dmarc), ("caa", caa), ("dnssec", dnssec)):
        run(key, fn)
    return result


def fetch(url: str) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    info = {
        "url": url,
        "ok": False,
        "status": None,
        "final_url": None,
        "headers": {},
        "body": "",
        "tls_version": None,
        "cert": None,
        "error": None,
    }
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT, context=ctx) as resp:
            info["status"] = resp.status
            info["final_url"] = resp.geturl()
            # Joined, because a site may send the same header more than once.
            info["headers"] = {k.lower(): ", ".join(resp.headers.get_all(k)) for k in resp.headers}
            raw = resp.read(MAX_BODY)
            info["body"] = raw.decode("utf-8", "replace")
            info["ok"] = True
    except urllib.error.HTTPError as exc:
        info["status"] = exc.code
        info["final_url"] = exc.geturl() if hasattr(exc, "geturl") else url
        info["headers"] = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
        try:
            info["body"] = exc.read(MAX_BODY).decode("utf-8", "replace")
        except Exception:
            info["body"] = ""
        info["ok"] = 200 <= exc.code < 400
        info["error"] = f"HTTP {exc.code}"
    except Exception as exc:
        info["error"] = str(exc)
    return info


def tls_details(domain: str) -> dict:
    info = {
        "connected": False,
        "tls_version": None,
        "cipher": None,
        "cert_subject": None,
        "cert_issuer": None,
        "not_after": None,
        "days_left": None,
        "cert_valid_now": None,
        "hostname_ok": None,
        "error": None,
    }
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((domain, 443), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                info["connected"] = True
                info["tls_version"] = ssock.version()
                cipher = ssock.cipher()
                info["cipher"] = cipher[0] if cipher else None
                cert = ssock.getpeercert()
                info["hostname_ok"] = True
                if cert:
                    subject = cert.get("subject") or ()
                    issuer = cert.get("issuer") or ()
                    info["cert_subject"] = _name(subject)
                    info["cert_issuer"] = _name(issuer)
                    not_after = cert.get("notAfter")
                    info["not_after"] = not_after
                    if not_after:
                        expires = dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
                        now = dt.datetime.now(dt.timezone.utc)
                        info["days_left"] = (expires - now).days
                        not_before = cert.get("notBefore")
                        starts = None
                        if not_before:
                            starts = dt.datetime.strptime(not_before, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
                        info["cert_valid_now"] = (starts is None or starts <= now) and expires >= now
    except ssl.SSLCertVerificationError as exc:
        info["error"] = f"Certificate verification failed: {exc}"
        info["hostname_ok"] = False
        info["cert_valid_now"] = False
    except Exception as exc:
        info["error"] = str(exc)
    return info


def _name(parts) -> str:
    bits = []
    for rdn in parts:
        for key, val in rdn:
            if key in ("commonName", "organizationName"):
                bits.append(val)
    return ", ".join(bits)


def openssl_version() -> str | None:
    exe = shutil.which("openssl")
    if not exe:
        return None
    try:
        out = subprocess.run([exe, "version"], capture_output=True, text=True, timeout=8)
        return (out.stdout or out.stderr).strip() or None
    except Exception:
        return None


def openssl_supports_group(group: str) -> bool:
    exe = shutil.which("openssl")
    if not exe:
        return False
    try:
        out = subprocess.run([exe, "list", "-tls-groups"], capture_output=True, text=True, timeout=8)
        text = (out.stdout or "") + "\n" + (out.stderr or "")
        groups = re.split(r"[:\s]+", text)
        return group in groups
    except Exception:
        return False


def openssl_handshake(domain: str, groups: str | None = None, tls13_only: bool = True) -> dict:
    exe = shutil.which("openssl")
    result = {"ran": False, "accepted": False, "group": None, "protocol": None, "detail": ""}
    if not exe:
        result["detail"] = "openssl is not installed."
        return result
    cmd = [exe, "s_client", "-connect", f"{domain}:443", "-servername", domain, "-brief"]
    if tls13_only:
        cmd.append("-tls1_3")
    if groups:
        cmd.extend(["-groups", groups])
    try:
        proc = subprocess.run(
            cmd,
            input="",
            capture_output=True,
            text=True,
            timeout=TIMEOUT + 4,
        )
        text = (proc.stdout or "") + "\n" + (proc.stderr or "")
        result["ran"] = True
        proto = re.search(r"Protocol version:\s*(\S+)", text)
        if not proto:
            proto = re.search(r"Protocol\s*:\s*(\S+)", text)
        group = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", text)
        if not group:
            group = re.search(r"Server Temp Key:\s*([^,\n]+)", text)
        result["protocol"] = proto.group(1) if proto else None
        result["group"] = group.group(1).strip() if group else None
        failed = bool(re.search(r"handshake failure|alert|no protocols available|wrong version", text, re.I)) and not result["protocol"]
        result["accepted"] = bool(result["protocol"]) and not failed and proc.returncode == 0
        if groups and result["group"]:
            # Server accepted the offered group only if it negotiated that group.
            offered = {g.strip().lower() for g in groups.split(":")}
            negotiated = result["group"].lower().replace(" ", "")
            result["accepted"] = result["accepted"] and any(g.replace(" ", "") in negotiated or negotiated in g.replace(" ", "") for g in offered)
        result["detail"] = (result["group"] or result["protocol"] or "No negotiated group reported.")
        if not result["accepted"] and not result["protocol"]:
            snippet = " ".join(text.split())[:240]
            result["detail"] = snippet or "Handshake did not complete."
    except subprocess.TimeoutExpired:
        result["ran"] = True
        result["detail"] = "TLS handshake timed out."
    except Exception as exc:
        result["detail"] = str(exc)
    return result


def check_tls(domain: str) -> dict:
    base = tls_details(domain)
    version = openssl_version()
    pq = {
        "openssl_version": version,
        "local_supports_x25519mlkem768": openssl_supports_group("X25519MLKEM768"),
        "supported": None,
        "negotiated_group": None,
        "tested_group": None,
        "detail": "",
    }
    default = openssl_handshake(domain, groups=None, tls13_only=False) if version else {"group": None, "protocol": None}
    pq["negotiated_group"] = default.get("group")

    if version and pq["local_supports_x25519mlkem768"]:
        pq["tested_group"] = "X25519MLKEM768"
        offered = openssl_handshake(domain, groups="X25519MLKEM768", tls13_only=True)
        # Only an explicit refusal counts as "no". A timeout or dropped connection is unknown.
        if offered.get("accepted"):
            pq["supported"] = True
            pq["detail"] = "Server completed a TLS 1.3 handshake offering only X25519MLKEM768."
        elif base["connected"] and re.search(r"alert|handshake failure", offered.get("detail") or "", re.I):
            pq["supported"] = False
            pq["detail"] = "Server refused a TLS 1.3 handshake when only X25519MLKEM768 was offered."
        else:
            pq["detail"] = "The post-quantum handshake gave no clear answer."
    else:
        pq["supported"] = None
        if not version:
            pq["detail"] = "OpenSSL is not installed, so hybrid post-quantum key exchange was not tested."
        else:
            pq["detail"] = (
                f"Local OpenSSL ({version}) cannot offer X25519MLKEM768 (needs 3.5 or later), "
                "so post-quantum key exchange was not tested. TLS version is still reported."
            )
    base["post_quantum"] = pq
    return base


def assess_csp(csp: str) -> tuple[float, str]:
    if not csp:
        return 0, "No enforced content security policy found."
    m = re.search(r"(?:^|[;,])\s*script-src\s+([^;,]*)", csp, re.I) or re.search(r"(?:^|[;,])\s*default-src\s+([^;,]*)", csp, re.I)
    if not m:
        return 0.25, "A policy exists, but it does not limit scripts."
    src = m.group(1).lower()
    loose = "'unsafe-inline'" in src or re.search(r"(^|\s)(\*|https?:)(\s|$)", src)
    if loose and not re.search(r"'(nonce-|sha\d+-|strict-dynamic)", src):
        return 0.5, "A policy exists, but it still allows broad or inline scripts."
    return 1, "A policy limits which scripts can run."


def header_checks(home: dict, skipped: bool = False) -> dict:
    labels = ["Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"]
    status = home.get("status")
    readable = bool(status) and status < 400 and str(home.get("final_url") or "").startswith("https:")
    if not readable:
        # A block page or an error page does not show the real site's headers.
        why = ("robots.txt asks automated visitors not to load the homepage, so it was not requested." if skipped
               else f"The homepage answered with status {status}, so its headers could not be read." if status
               else "The homepage could not be loaded.")
        return {label: {"share": None, "detail": why} for label in labels}
    h = home["headers"]
    csp = h.get("content-security-policy", "")
    m = re.search(r"max-age\s*=\s*\"?(\d+)", h.get("strict-transport-security", ""), re.I)
    age = int(m.group(1)) if m else 0
    framed = re.match(r"\s*(deny|sameorigin)", h.get("x-frame-options", ""), re.I) or "frame-ancestors" in csp.lower()
    found = {
        labels[0]: (1, "HSTS is on.") if age >= 15552000 else (0.5, "HSTS is on, but for less than six months.") if age else (0, "HSTS is not on."),
        labels[1]: assess_csp(csp),
        labels[2]: (1, "Set to nosniff.") if "nosniff" in h.get("x-content-type-options", "").lower() else (0, "Not set."),
        labels[3]: (1, "The site restricts who can frame it.") if framed else (0, "Other sites can frame this page."),
        labels[4]: (1, "A referrer policy is set.") if h.get("referrer-policy") else (0, "Not set."),
    }
    return {label: {"share": share, "detail": note} for label, (share, note) in found.items()}


def parse_robots(body: str, status: int | None) -> dict:
    text = body or ""
    looks_html = "<html" in text[:400].lower()
    present = status == 200 and not looks_html and bool(text.strip())
    mentioned = []
    if present:
        agents = {m.lower() for m in re.findall(r"^\s*user-agent\s*:\s*([^\s#]+)", text, re.I | re.M)}
        mentioned = [bot for bot in AI_CRAWLERS if bot.lower() in agents]
    return {
        "present": present,
        "status": status,
        "ai_crawlers_mentioned": mentioned,
        "detail": (
            "robots.txt mentions: " + ", ".join(mentioned)
            if mentioned
            else ("robots.txt found, but none of the listed AI crawlers are named." if present else "No usable robots.txt found.")
        ),
    }


def parse_security_txt(body: str, status: int | None) -> dict:
    text = body or ""
    looks_html = "<html" in text[:400].lower()
    present = status == 200 and not looks_html and bool(text.strip())
    contacts = []
    if present:
        for line in text.splitlines():
            if line.lower().startswith("contact:"):
                contacts.append(line.split(":", 1)[1].strip())
    return {
        "present": present,
        "status": status,
        "contacts": contacts,
        "has_contact": bool(contacts),
        "detail": (
            "Contact: " + "; ".join(contacts)
            if contacts
            else ("security.txt found, but no Contact field was published." if present else "No usable /.well-known/security.txt found.")
        ),
    }


def grade_for(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def score_report(data: dict) -> dict:
    items = []

    def add(section, label, points, share, note):
        """share is 0 to 1, or None when the check could not be completed."""
        items.append({
            "section": section,
            "label": label,
            "points": points,
            "earned": None if share is None else round(points * share, 1),
            "note": note,
        })

    tls = data["tls"]
    version = tls.get("tls_version") or ""
    if tls.get("connected"):
        share = {"TLSv1.3": 1, "TLSv1.2": 0.5}.get(version, 0.1)
        add("TLS", "TLS 1.3", 10, share, f"Negotiated {version or 'an unknown version'}.")
    else:
        add("TLS", "TLS 1.3", 10, None, "The TLS connection was not completed.")

    days = tls.get("days_left")
    if tls.get("hostname_ok") is False:
        add("TLS", "Certificate validity", 8, 0, "Browsers would not trust the certificate served for this domain.")
    elif not tls.get("connected"):
        add("TLS", "Certificate validity", 8, None, "The TLS connection was not completed.")
    elif days is not None and days < 14:
        add("TLS", "Certificate validity", 8, 0.5, f"Certificate is valid but expires in {days} days.")
    else:
        add("TLS", "Certificate validity", 8, 1, f"Certificate is valid. Days left: {days}.")

    pq = tls.get("post_quantum") or {}
    supported = pq.get("supported")
    add("TLS", "Hybrid post-quantum key exchange", 12, None if supported is None else int(supported), pq.get("detail") or "Not tested.")

    dns = data["dns"]
    for key, label, points in (("spf", "SPF", 8), ("dmarc", "DMARC", 12), ("caa", "CAA", 5), ("dnssec", "DNSSEC", 5)):
        add("DNS & email", label, points, dns[key]["share"], dns[key]["detail"])

    weights = {
        "Strict-Transport-Security": 6,
        "Content-Security-Policy": 6,
        "X-Content-Type-Options": 3,
        "X-Frame-Options": 3,
        "Referrer-Policy": 2,
    }
    for label, points in weights.items():
        add("HTTP headers", label, points, data["headers"][label]["share"], data["headers"][label]["detail"])

    # Worth 0 points: naming AI crawlers is a content choice, not a security control.
    add("Public AI & disclosure", "AI crawler rules in robots.txt", 0, 0, data["robots"]["detail"])

    sec = data["security_txt"]
    share = 1 if sec["has_contact"] else 0.3 if sec["present"] else 0 if sec["status"] in (200, 404, 410) else None
    add("Public AI & disclosure", "security.txt contact", 6, share, sec["detail"] if share is not None else "The file could not be requested.")

    known = [i for i in items if i["earned"] is not None]
    earned = round(sum(i["earned"] for i in known), 1)
    possible = sum(i["points"] for i in known)
    coverage = possible / sum(i["points"] for i in items)
    enough = coverage >= 0.6
    score = int(100 * earned / possible + 0.5) if enough else None
    return {"score": score, "grade": grade_for(score) if enough else None, "earned": earned, "possible": possible, "coverage": round(coverage, 2), "items": items}


def score_text(s: dict) -> str:
    if s["score"] is None:
        return "No score: too few checks finished"
    text = f"Score {s['score']} / 100"
    return text if s["coverage"] >= 1 else text + f", based on {round(s['coverage'] * 100)}% of the scored checks"


def points_text(item: dict) -> str:
    if not item["points"]:
        return "Not scored"
    return "Not known" if item["earned"] is None else f"{item['earned']:g} / {item['points']}"


def robots_allows_home(robots: dict, url: str) -> bool:
    if robots.get("status") != 200 or "<html" in robots["body"][:400].lower():
        return True
    parser = urllib.robotparser.RobotFileParser()
    parser.parse(robots["body"].splitlines())
    return parser.can_fetch(UA, url)


def build(domain: str) -> dict:
    dns = check_dns(domain)
    if not dns["exists"]:
        raise ValueError(f"{domain} was not found. Check the spelling.")
    robots_resp = fetch(f"https://{domain}/robots.txt")
    allowed = robots_allows_home(robots_resp, f"https://{domain}/")
    home = fetch(f"https://{domain}/") if allowed else {}
    sec_resp = fetch(f"https://{domain}/.well-known/security.txt")
    tls = check_tls(domain)
    data = {
        "brand": BRAND,
        "domain": domain,
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "dns": dns,
        "homepage": {
            "status": home.get("status"),
            "final_url": home.get("final_url"),
            "error": home.get("error"),
        },
        "headers": header_checks(home, skipped=not allowed),
        "robots": parse_robots(robots_resp.get("body") or "", robots_resp.get("status")),
        "security_txt": parse_security_txt(sec_resp.get("body") or "", sec_resp.get("status")),
        "tls": tls,
        "disclaimer": DISCLAIMER,
    }
    data["scoring"] = score_report(data)
    return data


def text_summary(data: dict) -> str:
    s = data["scoring"]
    lines = [
        f"{BRAND} — Public Security Snapshot",
        f"Domain: {data['domain']}",
        f"Generated: {data['generated_at']}",
        f"{score_text(s)}   Grade: {s['grade'] or 'none'}",
        "",
    ]
    current = None
    for item in s["items"]:
        if item["section"] != current:
            current = item["section"]
            lines.append(current)
        lines.append(f"  [{points_text(item)}] {item['label']}: {item['note']}")
    lines.append("")
    lines.append(DISCLAIMER)
    return "\n".join(lines)


def render_html(data: dict) -> str:
    s = data["scoring"]
    rows = []
    for item in s["items"]:
        rows.append(
            "<tr>"
            f"<td>{html.escape(item['section'])}</td>"
            f"<td>{html.escape(item['label'])}</td>"
            f"<td>{points_text(item)}</td>"
            f"<td>{html.escape(str(item['note']))}</td>"
            "</tr>"
        )
    grade = s["grade"] or "?"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(BRAND)} public snapshot — {html.escape(data['domain'])}</title>
<style>
  body {{ margin: 0; font-family: "Segoe UI", system-ui, sans-serif; background: #f4f7fb; color: #0f1c2e; line-height: 1.5; }}
  .wrap {{ width: min(920px, calc(100% - 32px)); margin: 0 auto; padding: 32px 0 48px; }}
  header {{ display: flex; justify-content: space-between; gap: 16px; align-items: center; }}
  .brand {{ font-weight: 750; font-size: 1.15rem; }}
  .muted {{ color: #4d5d73; }}
  .hero {{ background: #fff; border: 1px solid #d9e2ee; border-radius: 18px; padding: 24px; margin-top: 18px; display: flex; gap: 24px; align-items: center; }}
  .grade {{ width: 110px; height: 110px; border-radius: 24px; background: #0b3a5b; color: white; display: grid; place-items: center; font-size: 3rem; font-weight: 800; }}
  h1 {{ margin: 0 0 6px; font-size: 1.8rem; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #d9e2ee; border-radius: 14px; overflow: hidden; margin-top: 18px; }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid #e6edf5; vertical-align: top; font-size: 0.95rem; }}
  th {{ background: #eaf2f8; }}
  .note {{ background: #fff8eb; border: 1px solid #f0d7a6; border-radius: 12px; padding: 12px 14px; margin-top: 18px; color: #6b4e16; }}
  .cta {{ margin-top: 18px; background: #0b3a5b; color: white; border-radius: 16px; padding: 20px; }}
  .cta a {{ color: white; font-weight: 700; }}
  @media (max-width: 640px) {{ .hero {{ flex-direction: column; align-items: flex-start; }} }}
</style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="brand">{html.escape(BRAND)}</div>
      <div class="muted">Public security snapshot</div>
    </header>
    <section class="hero">
      <div class="grade">{html.escape(grade)}</div>
      <div>
        <h1>{html.escape(data['domain'])}</h1>
        <p class="muted">{html.escape(score_text(s))} · Generated {html.escape(data['generated_at'])}</p>
        <p>Passive review of public DNS, the public homepage response, TLS, robots.txt, and security.txt.</p>
      </div>
    </section>
    <table>
      <thead><tr><th>Area</th><th>Check</th><th>Points</th><th>What was observed</th></tr></thead>
      <tbody>
        {''.join(rows)}
      </tbody>
    </table>
    <div class="note">{html.escape(DISCLAIMER)}</div>
    <div class="cta">
      <strong>Want the full Post-Quantum TLS + AI Security Review?</strong>
      <p>This snapshot cannot see how a company's AI tools handle hidden instructions, permissions, or approvals. An authorized review can.</p>
      <p><a href="mailto:{CONTACT}?subject=Authorized%20review%20request%20for%20{urllib.parse.quote(data['domain'])}">Request a free match</a> · {html.escape(CONTACT)}</p>
    </div>
  </div>
</body>
</html>
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Passive public security snapshot for AQS Cyber.")
    parser.add_argument("domain", help="Public domain, for example cloudflare.com")
    parser.add_argument("--html", help="Write a branded HTML report to this path")
    parser.add_argument("--json", action="store_true", help="Print JSON instead of the text summary")
    args = parser.parse_args(argv)
    try:
        data = build(normalize_domain(args.domain))
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(render_html(data))
    if args.json:
        print(json.dumps(data, indent=2))
    else:
        print(text_summary(data))
        if args.html:
            print(f"\nHTML report: {args.html}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
