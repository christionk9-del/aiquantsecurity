# Changelog

Newest first. Rules for entries are in [AGENTS.md](../AGENTS.md).

## 2026-12-25 19:31 UTC, Claude

**Fixed in `passive_scorecard.py`**

- Failed or skipped checks counted as zero, so a timeout could give a company an F. They now show "Not known" and are left out of the score. No grade is given if under 60% of the scored checks finish.
- A domain that does not exist received an F. It now gives an error.
- An SPF record that approves every sender received full points, and so did a content security policy that allows inline scripts.
- Typing `www.company.com` looked for email records in the wrong place. Subdomains now use the parent domain's DMARC policy.
- Headers were read from error and block pages. These are now "Not known".
- The scan now skips the homepage if robots.txt disallows it.
- Only a clear refusal counts as "no post-quantum support". The older draft Kyber test was removed because it does not show support for the final standard.
- Naming AI crawlers in robots.txt no longer earns points. It is a content choice, not a security control.
- Reports explain each result in plain English instead of printing raw records.

**Fixed in `index.html`**

- The same email rules, www handling and failed-lookup handling as above. Points now use the same proportions as the Python script.
- The self-assessment gave "Moderate" to people who said they use no AI tools.

**Renamed:** the business is now AQS Cyber (AI Quantum Security), as decided by Christion. The footer no longer shows AiQuantSecurity.com, because nobody on the project owns that domain yet. The repository name is unchanged.

**Fixed:** the "Free matching" button in the header had unreadable dark text.

**Added:** tests, `AGENTS.md`, `docs/BRIEF.md`, this file, and a `.gitignore` that keeps reports and leads out of this public repository.

**Tested:** unit tests pass. The website check was run in a browser with stand-in DNS answers. DNS and homepage requests were run against example.com. The post-quantum handshake was not tested live.

**Effect on earlier reports:** scores will change. The cloudflare.com sample no longer earns full points for its content security policy, which allows inline scripts.
