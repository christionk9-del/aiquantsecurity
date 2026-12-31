# Changelog

Newest first. Rules for entries are in [AGENTS.md](../AGENTS.md).

## 2026-12-31 22:21 UTC, Grok

Renamed the family safety app from Circle Guard to Fam Alert, as Christion asked. The name changed on the welcome screen, the app header, the browser title, the home-screen name, and the share card.

**Tested:** Fam Alert production build and lint, the welcome screen in a browser, and `python3 -m unittest`. No real emergency message was sent.

## 2026-12-31 21:36 UTC, Grok

Circle Guard now keeps member, circle, and place names as plain text on the map and in the circle lists. Names may use letters, numbers, spaces, apostrophes, periods, and hyphens.

**Tested:** Circle Guard production build and lint, name sanitizer checks, and `python3 -m unittest`. No real emergency message was sent.

## 2026-12-31 21:34 UTC, Grok

Added Circle Guard in `circle-guard/`, a free family safety app with circle location sharing, place alerts, SOS, Protect this drive crash checks, and copyable prompts for free Claude or Grok. It is separate from the AQS Cyber site and should not be merged onto `aqscyber.com`.

**Tested:** `python3 -m unittest` in this repository. Circle Guard production build, create/join, map, SOS, crash check, places, and AI prompt copy in a browser. No real emergency message was sent.

## 2026-12-29 12:16 UTC, Claude

Removed the directory of other companies and its search button from `index.html`, as Christion asked. Visitors now ask AQS Cyber when they need a specialist or tool. Hardening is now section C.

**Tested:** scan, self-assessment, form and menu in a browser with stand-ins, layout at four screen sizes, and unit tests. No real form was sent.

## 2026-12-28 14:09 UTC, Claude

Changed "our partner network" to "specialist partners as needed" in `index.html`, the link preview text, the README and the brief, as Christion chose.

**Tested:** scan, self-assessment and form in a browser with stand-ins, layout at four screen sizes, and unit tests. No real form was sent.

## 2026-12-27 23:10 UTC, Claude

Christion decided that AQS Cyber and its partner network provide the services, so the site no longer describes itself as matching or an introducer. Changed the wording in `index.html`, `social-preview.png`, the link preview text, the report button in `passive_scorecard.py`, the README and the brief. The directory now says it is not a list of our partners. The partner-fee disclosure stays.

**Tested:** scan, self-assessment and form in a browser with stand-ins, layout at four screen sizes, and unit tests. No real form was sent.

## 2026-12-27 19:53 UTC, Claude

Replaced the "100 / 100, Grade A" claim in the hardening section of `index.html` with a list of settings, as Christion asked. The claim was wrong: our scanner gives the Content-Security-Policy 3 of 6, so the most the site can score is 97. TLS 1.3 and post-quantum key exchange are left off the list, because they could not be confirmed from here.

**Tested:** each listed DNS record and header was checked on the live domain. The page, scan and form were checked in a browser with stand-ins. Unit tests pass.

## 2026-12-27 19:42 UTC, Claude

Merged the new Quick-Fix Hardening section from `main` into this branch. Shortened its top labels, because they made phones scroll sideways. The privacy note now says Cloudflare delivers the site.

**Tested:** no sideways scrolling at 320, 390, 1010 and 1440 pixels. The scan and form work with stand-ins. Unit tests pass. No real form was sent.

## 2026-12-27 19:40 UTC, Claude

Changed the public contact address in `index.html` and `passive_scorecard.py` to christion@aqscyber.com, as Christion asked. The privacy note now says Porkbun forwards that mail. Also merged PR #3 into this branch, after checking that the four review fixes are correct, and removed a README line that was out of date.

**Tested:** links, form and layout in a browser with a stand-in for Formspree. DNS shows mail forwarding for the domain. No email or real form was sent.

## 2026-12-26 22:29 UTC, Claude

Fixed the "A" in the large sideways name being covered by the Free scan button in browsers with a bottom toolbar, which Christion reported from a phone. The name in `index.html` is now sized from the space above the button.

**Tested:** no overlap at eight screen sizes in Chromium, including one matching the reported phone and toolbar. The wide desktop layout is unchanged. Unit tests pass.

## 2026-12-26 22:07 UTC, Grok

Corrected the privacy wording after review. The note now says a checked domain can reach us if the visitor requests a match and sends the form, that the six self-assessment answers never leave the browser, and that we delete the copies we hold, including the Formspree copy. Also linked Cloudflare's privacy policy, said the site does not set cookies or use analytics, merged `main` so this branch includes the `aqscyber.com` `CNAME`, and updated the README and brief to match.

**Tested:** unit tests, and the privacy section and form note in a browser. No form was submitted.

## 2026-12-26 22:05 UTC, Claude

Christion connected aqscyber.com. Changed the three link preview addresses near the top of `index.html` from github.io to https://aqscyber.com/. The README and brief are left alone here, because PR #3 already edits those lines.

**Tested:** aqscyber.com loads over HTTPS and matches `main`, www forwards to it, and the preview image loads from the new address. Unit tests pass.

## 2026-12-26 17:20 UTC, Grok

Added a plain-English privacy section to `index.html`, linked from the match form, Contact and the footer. The note covers the domain check, the self-assessment, Formspree, GitHub Pages, email, sharing, and deletion. It says it is not legal advice. Also updated the README so a custom domain is not connected until the purchased name is confirmed, and recorded the Formspree and privacy facts in `docs/BRIEF.md`.

**Tested:** unit tests, and the privacy section, form note and footer link in a browser. No form was submitted.

## 2026-12-26 17:14 UTC, Claude

Connected the match form in `index.html` to Formspree with the address Christion supplied. The button now says "Send my answers", and a note under it explains how answers are used, stored and deleted. The button is locked while sending, to prevent duplicates.

**Tested:** success, rejection and no connection in a browser with a stand-in for Formspree. No real submission was sent.

## 2026-12-26 16:07 UTC, Claude

Added `social-preview.png` (1200 by 630, with the logo) and the link preview tags in `index.html`. The tags use the GitHub Pages address, so they must change when a custom domain is connected. The README has the step. Not tested in real apps, because the site is not live yet.

## 2026-12-26 01:47 UTC, Claude

The dark blur behind the opening screen captions in `index.html` now fades out on all sides instead of ending in a hard box. Checked in Chromium at four screen sizes.

## 2026-12-26 01:46 UTC, Claude

Added a soft dark blur behind the small captions on the opening screen of `index.html`, and made their text white, so they are easier to read. Checked in a browser at four screen sizes.

## 2026-12-26 01:44 UTC, Claude

**Changed in `index.html`**, as Christion asked:

- The menu button moved from the bottom corner to the top left.
- Added About us (founded by a US Navy veteran, how referrals and fees work) and Contact us. Both are in the menu. The footer also mentions the Navy veteran founder.
- Do not add rank, dates, Navy logos or a "certified veteran-owned" claim unless Christion supplies it.

**Tested:** menu, links, search and layout in a browser at four screen sizes.

## 2026-12-26 00:18 UTC, Claude

The copyright line on the opening screen of `index.html` now names AQS Cyber instead of KirkCapital LLC, as Christion asked. The footer still says the site is operated by KirkCapital LLC. Text change only.

## 2026-12-25 23:57 UTC, Claude

**Redesigned `index.html`** in the dark style Christion chose from screenshots: charcoal and black, off-white type, oversized name, thin square boxes, and yellow, red and teal points. The artwork, logo and wording are original.

- The background is a lattice drawn in code, a nod to the lattice maths behind post-quantum encryption. It is decoration, not live data, and it stays still for visitors who ask for reduced motion.
- Section order is now Free scan, Services, Directory, Get matched, with a menu and a search shortcut.
- The scan rules, directory entries and match form work as before. Copy was shortened, and a note now says that lookups go through Cloudflare's public DNS.
- Added `fonts/` with Host Grotesk (open licence included), served from this site.

**Tested:** scan, menu, search and match form in a browser at phone and desktop sizes, with stand-in DNS answers. Unit tests pass.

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
