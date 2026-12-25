import unittest
from unittest.mock import patch

import passive_scorecard as p

TLS = {"connected": True, "tls_version": "TLSv1.3", "hostname_ok": True, "days_left": 50, "post_quantum": {"supported": True}}
NO_TLS = {"connected": False, "error": "timed out", "post_quantum": {"supported": None}}
HEADERS = {"strict-transport-security": "max-age=31536000", "content-security-policy": "script-src 'self'; frame-ancestors 'none'",
           "x-content-type-options": "nosniff", "referrer-policy": "no-referrer"}
TXT = {"a.com": ["v=spf1 -all"], "_dmarc.a.com": ["v=DMARC1; p=reject"]}


def scan(domain="a.com", txt=TXT, tls=TLS, pages=None, dns_error=None, status=0):
    pages = {"/": {"headers": HEADERS}, "/robots.txt": {}, "/.well-known/security.txt": {"body": "Contact: mailto:s@a.com"}, **(pages or {})}
    asked = []

    def doh(name, rtype, dnssec=False):
        if dns_error:
            raise dns_error
        if rtype == "TXT":
            return {"Status": status, "Answer": [{"type": 16, "data": f'"{t}"'} for t in txt.get(name, [])]}
        return {"Status": status, "AD": True, "Answer": [{"type": 257, "data": "0 issue x"}]}

    def fetch(url):
        path = url.split(domain, 1)[1]
        asked.append(path)
        return {"status": 200, "final_url": url, "headers": {}, "body": "", **pages[path]}

    with patch.object(p, "doh", doh), patch.object(p, "fetch", fetch), patch.object(p, "check_tls", lambda d: tls):
        data = p.build(domain)
    p.render_html(data), p.text_summary(data)
    return data["scoring"], {i["label"]: i["earned"] for i in data["scoring"]["items"]}, asked


class Scorecard(unittest.TestCase):
    def test_strong_site(self):
        self.assertEqual(scan()[0]["score"], 100)

    def test_failures_are_unknown_not_zero(self):
        dead = {"status": None}
        s, items, _ = scan(dns_error=OSError("timeout"), tls=NO_TLS, pages={k: dead for k in ("/", "/robots.txt", "/.well-known/security.txt")})
        self.assertIsNone(s["score"])
        self.assertIsNone(items["DMARC"])
        self.assertIsNone(scan(pages={"/": {"status": 403}})[1]["Content-Security-Policy"])
        untested = scan(tls={**TLS, "post_quantum": {"supported": None}})
        self.assertEqual((untested[0]["score"], untested[1]["Hybrid post-quantum key exchange"]), (100, None))

    def test_missing_domain_is_rejected(self):
        with self.assertRaises(ValueError):
            scan(status=3)

    def test_spf(self):
        for records, share in (([], 0), (["v=spf1 +all"], 0), (["v=spf1 all"], 0), (["v=spf1 ?all"], .5), (["v=spf1 ~all"], 1),
                               (["v=spf1 redirect=b.com"], 1), (["v=spf1 -all", "v=spf1 ~all"], 0)):
            self.assertEqual(p.assess_spf(records)[0], share, records)

    def test_dmarc(self):
        for record, share in (("v=DMARC1; p=none", .4), ("v=DMARC1; p=reject; pct=10", .5), ("v=DMARC1; p=reject; pct=100", 1)):
            self.assertEqual(p.assess_dmarc([record])[0], share, record)
        self.assertEqual(scan("shop.a.com")[1]["DMARC"], 12)
        self.assertEqual(scan("shop.a.com", txt={"_dmarc.a.com": ["v=DMARC1; p=reject; sp=none"]})[1]["DMARC"], 4.8)

    def test_csp(self):
        for csp, share in (("", 0), ("frame-ancestors 'none'", .25), ("script-src 'self' 'unsafe-inline'", .5),
                           ("script-src 'nonce-x' 'unsafe-inline'", 1), ("default-src 'self'", 1)):
            self.assertEqual(p.assess_csp(csp)[0], share, csp)

    def test_robots_is_respected(self):
        s, items, asked = scan(pages={"/robots.txt": {"body": "User-agent: *\nDisallow: /"}})
        self.assertNotIn("/", asked)
        self.assertIsNone(items["Strict-Transport-Security"])

    def test_www_is_removed(self):
        self.assertEqual(p.normalize_domain("https://www.company.com/x"), "company.com")
        self.assertEqual(p.normalize_domain("www.com"), "www.com")


if __name__ == "__main__":
    unittest.main()
