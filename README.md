# AQS Cyber

AQS Cyber (AI Quantum Security) is an independent directory and free vendor-matching site for AI security (prompt injection and AI agent defense) and post-quantum readiness.

This repository hosts the static site on GitHub Pages.

Preview (before the custom domain is connected): https://christionk9-del.github.io/aiquantsecurity/

No `CNAME` file is committed yet, so the `github.io` preview works over HTTPS before AiQuantSecurity.com is registered.

## Connect a custom domain

The steps below use AiQuantSecurity.com, which was chosen before the business was renamed. Replace it if a new domain is picked.

Do this only after the domain is purchased. At the domain registrar, create these DNS records:

| Type | Host | Value |
| --- | --- | --- |
| A | @ | 185.199.108.153 |
| A | @ | 185.199.109.153 |
| A | @ | 185.199.110.153 |
| A | @ | 185.199.111.153 |
| CNAME | www | christionk9-del.github.io |

Then:

1. In the repository, open **Settings → Pages**.
2. Under **Custom domain**, enter `aiquantsecurity.com` and save. GitHub adds a `CNAME` file at that point.
3. After DNS checks pass, turn on **Enforce HTTPS**.
4. In `index.html`, change the three `github.io` addresses near the top to the new domain, so link previews keep working.

## Connect Formspree (2 steps)

The intake form works without Formspree: it builds a brief with **Copy Brief** and a pre-filled email to christion.kirkley@kirkcapital.biz.

1. Create a free form at [Formspree](https://formspree.io/) and set the notification email to christion.kirkley@kirkcapital.biz. Copy the form endpoint, which looks like `https://formspree.io/f/YOUR_FORM_ID`.
2. In `index.html`, find this line near the top of the `<script>` and paste the endpoint between the quotes:

```js
var FORMSPREE_ENDPOINT = "";
```

Commit the change. When the endpoint is set, submitting the 5-question form sends the brief to Formspree as JSON and still shows Copy Brief and the email button as a fallback.


## Free public snapshot lead magnet

The homepage includes **Free Public Security Snapshot & AI Risk Scorecard**.

- **Instant Public Domain Check** runs in the browser with public DNS-over-HTTPS lookups for SPF, DMARC, CAA, and DNSSEC. It does not scan the site, test ports, or probe AI systems.
- **60-Second AI Agent Risk Self-Assessment** scores six answers the visitor gives about their own AI use. It is self-reported, not a technical test.
- Both results can pre-fill the 5-question match form.

`SCORECARD_API_URL` in `index.html` is optional and empty by default. Set it only if `passive_scorecard.py` is later hosted behind an API that returns JSON with `score` and `grade`.

## Run the full passive scorecard locally

`passive_scorecard.py` is a Python 3 script. It uses the standard library, plus the `openssl` command if it is installed, to check hybrid post-quantum key exchange.

It only reads public information:

- DNS-over-HTTPS for SPF, DMARC, CAA, and DNSSEC
- One normal HTTPS GET of `/robots.txt`
- One normal HTTPS GET of the homepage, used for security headers. Skipped if robots.txt disallows it.
- One normal HTTPS GET of `/.well-known/security.txt`
- Standard TLS handshakes on port 443 to read the TLS version, certificate dates, and whether `X25519MLKEM768` is accepted

It does not port-scan, fuzz, or send prompt-injection attacks.

```bash
python3 passive_scorecard.py cloudflare.com
python3 passive_scorecard.py cloudflare.com --html report.html
python3 passive_scorecard.py cloudflare.com --json
```

The score is a 0–100 public snapshot with an A–F grade. It is not an authorized penetration test or an AI prompt-injection audit.

Checks that could not be completed show "Not known" and do not lower the score. If fewer than 60% of the scored checks finish, no grade is given. The post-quantum check needs OpenSSL 3.5 or later on your machine; with an older version it shows "Not known".

Do not run this script behind a public web address as it is. It does not stop visitors from pointing it at private network addresses.

## Tests

```bash
python3 -m unittest
```

## Working on this project

Read [AGENTS.md](AGENTS.md) first. Current facts are in [docs/BRIEF.md](docs/BRIEF.md), and every change is recorded in [docs/CHANGELOG.md](docs/CHANGELOG.md).
