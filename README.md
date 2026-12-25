# AiQuant Security

AiQuant Security (AiQuantSecurity.com) is an independent directory and free vendor-matching site for AI security (prompt injection and AI agent defense) and post-quantum readiness.

This repository hosts the static site on GitHub Pages.

Preview (before the custom domain is connected): https://christionk9-del.github.io/aiquantsecurity/

No `CNAME` file is committed yet, so the `github.io` preview works over HTTPS before AiQuantSecurity.com is registered.

## Point AiQuantSecurity.com at GitHub Pages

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

## Connect Formspree (2 steps)

The intake form works without Formspree: it builds a brief with **Copy Brief** and a pre-filled email to christion.kirkley@kirkcapital.biz.

1. Create a free form at [Formspree](https://formspree.io/) and set the notification email to christion.kirkley@kirkcapital.biz. Copy the form endpoint, which looks like `https://formspree.io/f/YOUR_FORM_ID`.
2. In `index.html`, find this line near the top of the `<script>` and paste the endpoint between the quotes:

```js
var FORMSPREE_ENDPOINT = "";
```

Commit the change. When the endpoint is set, submitting the 5-question form sends the brief to Formspree as JSON and still shows Copy Brief and the email button as a fallback.
