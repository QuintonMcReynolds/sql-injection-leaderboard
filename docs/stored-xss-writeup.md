# Stored XSS: the leaderboard name field

**Vulnerability:** Stored (persistent) Cross-Site Scripting
**OWASP Top 10:** A03:2021 — Injection
**CWE:** CWE-79

## Summary

The leaderboard lets players submit a name and score. In the vulnerable build,
the submitted name is stored and later rendered into the page as **raw HTML**.
A name containing a `<script>` tag is therefore saved once and then executes in
the browser of *every* visitor who loads the leaderboard — classic stored XSS.
The hardened build renders names through the template engine's automatic HTML
escaping, so the same input is displayed as harmless text.

## The flaw

Flask's template engine (Jinja2) escapes variables by default. The vulnerable
template deliberately turns that protection off with the `|safe` filter:

```html
<td>{{ row.name | safe }}</td>
```

`|safe` tells the template "this value is already safe HTML, render it verbatim."
It isn't — it's attacker-controlled input. So a stored name like
`<script>...</script>` is written into the page as live markup and runs.

Why "stored" matters: the payload is persisted in the database, so it fires for
anyone who views the board, with no need to trick each victim individually. That
makes it more dangerous than reflected XSS.

## The fix

Remove `|safe` and let automatic escaping do its job:

```html
<td>{{ row.name }}</td>
```

Now `<script>` is rendered as the text `&lt;script&gt;` — visible as characters,
never executed. The hardened build also caps the stored name length as basic
input validation.

### Principle

Escape (encode) untrusted data **for the context it's rendered into**. For HTML
body content that means HTML-entity encoding, which frameworks do automatically
unless you opt out. Never disable auto-escaping on user input.

## Defense in depth

- **Content-Security-Policy header** to restrict what scripts can run, limiting
  impact if an escaping mistake slips through.
- **Input validation** on the name (length, allowed characters).
- Treat output encoding as the primary control; validation is a backstop.

## Proving it

With both apps running, submit a name of `<script>alert(1)</script>`:

- **Vulnerable (:5001):** the markup is stored and rendered raw (an automated
  check confirms the literal `<script>` tag appears in the page source).
- **Hardened (:5002):** the same input comes back as escaped text
  (`&lt;script&gt;`), so it never executes.

## What this demonstrates

- Understanding stored vs. reflected XSS and why persistence raises severity
- Recognizing an unsafe templating pattern (`|safe` on user input)
- Fixing it with contextual output encoding, the correct primary control
- Layering CSP and validation as defense in depth

## References

- OWASP XSS Prevention Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html
- CWE-79 — https://cwe.mitre.org/data/definitions/79.html
- PortSwigger XSS — https://portswigger.net/web-security/cross-site-scripting
