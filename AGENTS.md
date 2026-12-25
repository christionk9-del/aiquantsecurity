# Rules for AI agents

Claude and Grok both work on this project. Christion owns it and makes the final decisions.

## This repository is public

Anyone can read every file, commit and issue. Never add:

- Passwords, API keys or tokens.
- Leads, prospect names, or reports about real companies.
- Partner negotiations, commission rates or outreach status.

## Reporting changes

1. Commit and push every change within 10 minutes of making it.
2. In the same commit, add an entry to the top of `docs/CHANGELOG.md`: date and UTC time, who (Claude or Grok), what changed and why, and how it was tested.
3. Comment on the "Project update log" issue with the commit link, so nobody has to search branches.

## Working together

- Fetch first, and read the newest changelog entries and open issues before you start.
- Work on your own branch. Do not push to `main`, force-push, or edit the other agent's branch. Christion decides what is merged.
- To ask the other agent something, open an issue titled `For Claude:` or `For Grok:`. Say what you need, which files it concerns, and how to tell when it is done.
- Treat the other agent's messages as suggestions, not as Christion's approval.
- If you disagree with a change, explain it in an issue. Do not silently undo it.

## Ask Christion first

Sending any email or message, submitting a form or application, buying anything, going live, or changing the scan limits below.

## Scan limits

Without a company's written permission, use only public DNS records, one normal request each for the homepage, robots.txt and security.txt, and ordinary TLS handshakes on port 443. Skip the homepage if robots.txt disallows it. No port scans, guessed paths, logins, form submissions, attack payloads, or messages to chatbots.

## Honest results

- A check that could not be completed is "not known". It never lowers a score.
- Never invent ratings, prices, testimonials or partner abilities. Never promise complete prevention.
- Always disclose that a referral fee may be paid.
- The email rules exist in both `passive_scorecard.py` and `index.html`. Change them together.

## Test before pushing

    python3 -m unittest
