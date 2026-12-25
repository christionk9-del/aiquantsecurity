#!/usr/bin/env python3
"""AiQuant Security — passive public security snapshot.

Read-only checks against publicly available information only:
  * DNS-over-HTTPS lookups (SPF, DMARC, CAA, DNSSEC)
  * One normal HTTPS GET of the homepage (TLS version, certificate, security headers)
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

BRAND = "AiQuant Security"
CONTACT = "christion.kirkley@kirkcapital.biz"
UA = "AiQuantSecurity-PublicSnapshot/1.0 (+passive public-data check)"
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
        return json.loads(resp.read().decode("utf-8", "replace"))


def txt_records(payload: dict) -> list[str]:
    out = []
    for ans in payload.get("Answer") or []:
        if ans.get("type") == 16:
            data = str(ans.get("data") or "")
            # DoH JSON quotes TXT chunks; join quoted pieces.
            parts = re.findall(r'"([^"]*)"', data)
            out.append("".join(parts) if parts else data.strip('"'))
    return out


def check_dns(domain: str) -> dict:
    result = {
        "spf": {"present": False, "records": [], "detail": ""},
        "dmarc": {"present": False, "policy": None, "records": [], "detail": ""},
        "caa": {"present": False, "records": [], "detail": ""},
        "dnssec": {"authenticated": False, "detail": ""},
        "errors": [],
    }
    try:
        txt = txt_records(doh(domain, "TXT"))
        spf = [r for r in txt if r.lower().startswith("v=spf1")]
        result["spf"]["records"] = spf
        result["spf"]["present"] = bool(spf)
        result["spf"]["detail"] = spf[0] if spf else "No SPF (v=spf1) TXT record found."
    except Exception as exc:
        result["errors"].append(f"SPF lookup failed: {exc}")
        result["spf"]["detail"] = "SPF lookup failed."

    try:
        txt = txt_records(doh("_dmarc." + domain, "TXT"))
        dmarc = [r for r in txt if r.lower().startswith("v=dmarc1")]
        result["dmarc"]["records"] = dmarc
        result["dmarc"]["present"] = bool(dmarc)
        policy = None
        if dmarc:
            m = re.search(r"(?:^|;)\s*p\s*=\s*([a-z]+)", dmarc[0], re.I)
            policy = m.group(1).lower() if m else None
        result["dmarc"]["policy"] = policy
        if not dmarc:
            result["dmarc"]["detail"] = "No DMARC record found at _dmarc." + domain + "."
        else:
            result["dmarc"]["detail"] = dmarc[0]
    except Exception as exc:
        result["errors"].append(f"DMARC lookup failed: {exc}")
        result["dmarc"]["detail"] = "DMARC lookup failed."

    try:
        payload = doh(domain, "CAA")
        records = []
        for ans in payload.get("Answer") or []:
            if ans.get("type") == 257:
                records.append(str(ans.get("data") or ""))
        result["caa"]["records"] = records
        result["caa"]["present"] = bool(records)
        result["caa"]["detail"] = "; ".join(records) if records else "No CAA record found."
    except Exception as exc:
        result["errors"].append(f"CAA lookup failed: {exc}")
        result["caa"]["detail"] = "CAA lookup failed."

    try:
        payload = doh(domain, "A", dnssec=True)
        ad = bool(payload.get("AD"))
        result["dnssec"]["authenticated"] = ad
        result["dnssec"]["detail"] = (
            "Resolver marked the answer as DNSSEC-authenticated (AD flag set)."
            if ad
            else "Resolver did not set the DNSSEC AD flag for this domain."
        )
    except Exception as exc:
        result["errors"].append(f"DNSSEC lookup failed: {exc}")
        result["dnssec"]["detail"] = "DNSSEC lookup failed."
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
            info["headers"] = {k.lower(): v for k, v in resp.headers.items()}
            raw = resp.read(MAX_BODY)
            info["body"] = raw.decode("utf-8", "replace")
            info["ok"] = True
            sock = getattr(resp, "fp", None)
            # TLS details are collected separately so redirects do not hide them.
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
        "local_supports_x25519kyber768": openssl_supports_group("X25519Kyber768Draft00") or openssl_supports_group("X25519Kyber768"),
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
        pq["supported"] = bool(offered.get("accepted"))
        if pq["supported"]:
            pq["detail"] = "Server completed a TLS 1.3 handshake offering only X25519MLKEM768."
        else:
            pq["detail"] = "Server did not complete a TLS 1.3 handshake when only X25519MLKEM768 was offered. " + (offered.get("detail") or "")
    elif version and pq["local_supports_x25519kyber768"]:
        group = "X25519Kyber768Draft00" if openssl_supports_group("X25519Kyber768Draft00") else "X25519Kyber768"
        pq["tested_group"] = group
        offered = openssl_handshake(domain, groups=group, tls13_only=True)
        pq["supported"] = bool(offered.get("accepted"))
        pq["detail"] = (
            f"Server completed a handshake offering only {group}."
            if pq["supported"]
            else f"Server did not complete a handshake when only {group} was offered."
        )
    else:
        pq["supported"] = None
        if not version:
            pq["detail"] = "OpenSSL is not installed, so hybrid post-quantum key exchange was not tested."
        else:
            pq["detail"] = (
                f"Local OpenSSL ({version}) cannot offer X25519MLKEM768 or X25519Kyber768, "
                "so post-quantum key exchange was not tested. TLS version is still reported."
            )
    base["post_quantum"] = pq
    return base


def header_checks(headers: dict) -> dict:
    wanted = {
        "strict-transport-security": "Strict-Transport-Security",
        "content-security-policy": "Content-Security-Policy",
        "x-content-type-options": "X-Content-Type-Options",
        "x-frame-options": "X-Frame-Options",
        "referrer-policy": "Referrer-Policy",
    }
    found = {}
    for key, label in wanted.items():
        val = headers.get(key)
        found[label] = {"present": bool(val), "value": val or ""}
    csp = headers.get("content-security-policy") or ""
    if not found["X-Frame-Options"]["present"] and "frame-ancestors" in csp.lower():
        found["X-Frame-Options"] = {
            "present": True,
            "value": "Covered by Content-Security-Policy frame-ancestors",
        }
    return found


def parse_robots(body: str, status: int | None) -> dict:
    text = body or ""
    looks_html = "<html" in text[:400].lower()
    present = status == 200 and not looks_html and bool(text.strip())
    mentioned = []
    if present:
        lower = text.lower()
        for bot in AI_CRAWLERS:
            if bot.lower() in lower:
                mentioned.append(bot)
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

    def add(section, label, points, earned, note):
        items.append({
            "section": section,
            "label": label,
            "points": points,
            "earned": earned,
            "note": note,
        })

    tls = data["tls"]
    version = (tls.get("tls_version") or "")
    if version == "TLSv1.3":
        add("TLS", "TLS 1.3", 10, 10, "Homepage negotiated TLS 1.3.")
    elif version == "TLSv1.2":
        add("TLS", "TLS 1.3", 10, 5, "Homepage negotiated TLS 1.2, not TLS 1.3.")
    elif tls.get("connected"):
        add("TLS", "TLS 1.3", 10, 1, f"Negotiated {version or 'an older TLS version'}.")
    else:
        add("TLS", "TLS 1.3", 10, 0, tls.get("error") or "Could not complete a TLS connection.")

    if tls.get("cert_valid_now") and tls.get("hostname_ok"):
        days = tls.get("days_left")
        if days is not None and days < 14:
            add("TLS", "Certificate validity", 8, 4, f"Certificate is valid but expires in {days} days.")
        else:
            add("TLS", "Certificate validity", 8, 8, f"Certificate is valid. Days left: {days}.")
    else:
        add("TLS", "Certificate validity", 8, 0, tls.get("error") or "Certificate was not confirmed valid.")

    pq = tls.get("post_quantum") or {}
    if pq.get("supported") is True:
        add("TLS", "Hybrid post-quantum key exchange", 12, 12, pq.get("detail") or "Supported.")
    elif pq.get("supported") is False:
        add("TLS", "Hybrid post-quantum key exchange", 12, 0, pq.get("detail") or "Not observed.")
    else:
        add("TLS", "Hybrid post-quantum key exchange", 12, 0, pq.get("detail") or "Not tested.")

    dns = data["dns"]
    add("DNS & email", "SPF", 8, 8 if dns["spf"]["present"] else 0, dns["spf"]["detail"])
    if not dns["dmarc"]["present"]:
        add("DNS & email", "DMARC", 12, 0, dns["dmarc"]["detail"])
    else:
        policy = dns["dmarc"]["policy"]
        if policy == "reject":
            earned = 12
        elif policy == "quarantine":
            earned = 9
        elif policy == "none":
            earned = 5
        else:
            earned = 4
        add("DNS & email", "DMARC", 12, earned, f"DMARC policy p={policy or 'unspecified'}. {dns['dmarc']['detail']}")
    add("DNS & email", "CAA", 5, 5 if dns["caa"]["present"] else 0, dns["caa"]["detail"])
    add("DNS & email", "DNSSEC", 5, 5 if dns["dnssec"]["authenticated"] else 0, dns["dnssec"]["detail"])

    headers = data["headers"]
    weights = {
        "Strict-Transport-Security": 6,
        "Content-Security-Policy": 6,
        "X-Content-Type-Options": 3,
        "X-Frame-Options": 3,
        "Referrer-Policy": 2,
    }
    for label, pts in weights.items():
        item = headers.get(label) or {"present": False, "value": ""}
        add("HTTP headers", label, pts, pts if item.get("present") else 0, item.get("value") or "Not present on the homepage response.")

    robots = data["robots"]
    if robots["ai_crawlers_mentioned"]:
        add("Public AI & disclosure", "AI crawler rules in robots.txt", 8, 8, robots["detail"])
    elif robots["present"]:
        add("Public AI & disclosure", "AI crawler rules in robots.txt", 8, 3, robots["detail"])
    else:
        add("Public AI & disclosure", "AI crawler rules in robots.txt", 8, 0, robots["detail"])

    sec = data["security_txt"]
    if sec["has_contact"]:
        add("Public AI & disclosure", "security.txt contact", 6, 6, sec["detail"])
    elif sec["present"]:
        add("Public AI & disclosure", "security.txt contact", 6, 2, sec["detail"])
    else:
        add("Public AI & disclosure", "security.txt contact", 6, 0, sec["detail"])

    earned = sum(i["earned"] for i in items)
    possible = sum(i["points"] for i in items)
    score = round(100 * earned / possible) if possible else 0
    return {"score": score, "grade": grade_for(score), "earned": earned, "possible": possible, "items": items}


def build(domain: str) -> dict:
    dns = check_dns(domain)
    home = fetch(f"https://{domain}/")
    robots_resp = fetch(f"https://{domain}/robots.txt")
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
        "headers": header_checks(home.get("headers") or {}),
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
        f"Score: {s['score']}/100   Grade: {s['grade']}",
        "",
    ]
    current = None
    for item in s["items"]:
        if item["section"] != current:
            current = item["section"]
            lines.append(current)
        lines.append(f"  [{item['earned']}/{item['points']}] {item['label']}: {item['note']}")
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
            f"<td>{item['earned']} / {item['points']}</td>"
            f"<td>{html.escape(str(item['note']))}</td>"
            "</tr>"
        )
    grade = s["grade"]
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
        <p class="muted">Score {s['score']} / 100 · Generated {html.escape(data['generated_at'])}</p>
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
    parser = argparse.ArgumentParser(description="Passive public security snapshot for AiQuant Security.")
    parser.add_argument("domain", help="Public domain, for example cloudflare.com")
    parser.add_argument("--html", help="Write a branded HTML report to this path")
    parser.add_argument("--json", action="store_true", help="Print JSON instead of the text summary")
    args = parser.parse_args(argv)
    try:
        domain = normalize_domain(args.domain)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    data = build(domain)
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
