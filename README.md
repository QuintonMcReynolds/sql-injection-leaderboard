# Vulnerable Leaderboard — vulnerable vs. hardened

A small game leaderboard web app (Flask + SQLite), built twice: once with two
deliberate web vulnerabilities and once with both **fixed**. It shows the full
security engineering loop — find the flaw, understand it, remediate it, and
verify the fix — across two different vulnerability classes.

**Vulnerabilities covered:**

| Flaw | Where | OWASP | CWE | Write-up |
|------|-------|-------|-----|----------|
| SQL Injection | player search | A03: Injection | CWE-89 | [docs/sql-injection-writeup.md](docs/sql-injection-writeup.md) |
| Stored XSS | score submission | A03: Injection | CWE-79 | [docs/stored-xss-writeup.md](docs/stored-xss-writeup.md) |

> Built as a security portfolio project. Both apps bind to `127.0.0.1` only and
> are meant to run locally for learning. Don't deploy the vulnerable build.

## Why this project

The vulnerable build has two independent flaws: the search box leaks an unrelated
`users` table (SQL injection), and the score-submission name is rendered as raw
HTML (stored XSS). The hardened build fixes both — a parameterized query and
output escaping. The interesting part isn't the attacks; it's that each fix is
small, and understanding *why* it works is the whole skill.

## Structure

```
sql-injection-leaderboard/
├── README.md
├── requirements.txt
├── vulnerable/app.py      # intentionally vulnerable (SQLi + stored XSS)
├── hardened/app.py        # both fixed
├── docs/
│   ├── sql-injection-writeup.md
│   └── stored-xss-writeup.md
└── demo/demonstrate.py    # proves the SQLi fix (vuln leaks, hardened doesn't)
```

## Run it

```bash
pip install -r requirements.txt

# terminal 1
python vulnerable/app.py      # http://127.0.0.1:5001

# terminal 2
python hardened/app.py        # http://127.0.0.1:5002

# terminal 3 — verify the difference
python demo/demonstrate.py
```

Then open both URLs in a browser and try the search box yourself. The vulnerable
app prints the exact SQL it ran, so you can watch your input change the query.

## The fixes, each one small

```python
# SQL injection — vulnerable vs. hardened
query = "SELECT name, score FROM scores WHERE name LIKE '%" + term + "%'"   # bad
query = "SELECT name, score FROM scores WHERE name LIKE ?"                  # good
```

```html
<!-- Stored XSS — vulnerable vs. hardened (template) -->
<td>{{ row.name | safe }}</td>   <!-- bad: renders stored input as raw HTML -->
<td>{{ row.name }}</td>          <!-- good: auto-escaped, shown as text -->
```

## Skills demonstrated

- Locating and explaining two different injection flaws from source
- UNION-based SQL injection mechanics; stored vs. reflected XSS
- Correct remediation per class: parameterized queries, contextual output encoding
- Defense in depth: least privilege, input validation, CSP, safe error handling
- Verifying fixes with reproducible checks

## Disclaimer

Educational use only. The vulnerable build is intentionally insecure; run it only
on a machine you control, never on a network or public host.
