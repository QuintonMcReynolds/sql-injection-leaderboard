# SQL Injection Leaderboard — vulnerable vs. hardened

A small game leaderboard web app (Flask + SQLite), built twice: once with a
**SQL injection vulnerability** (CWE-89) and once with it **fixed**. It shows the
full security engineering loop — find the flaw, understand it, remediate it, and
verify the fix.

> Built as a security portfolio project. Both apps bind to `127.0.0.1` only and
> are meant to run locally for learning. Don't deploy the vulnerable build.

## Why this project

The leaderboard's player-search box in the vulnerable build can be abused to read
an unrelated `users` table — leaking an admin password hash through a search
feature. The hardened build fixes it with a parameterized query. The interesting
part isn't the attack; it's that the fix is one line, and understanding *why*
that line works is the whole skill.

Full analysis: **[docs/sql-injection-writeup.md](docs/sql-injection-writeup.md)**

## Structure

```
sql-injection-leaderboard/
├── README.md
├── requirements.txt
├── vulnerable/app.py      # intentionally vulnerable (string-concatenated query)
├── hardened/app.py        # fixed (bound parameter + input validation)
├── docs/sql-injection-writeup.md
└── demo/demonstrate.py    # proves vulnerable leaks, hardened doesn't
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

## The fix in one diff

```python
# vulnerable
query = "SELECT name, score FROM scores WHERE name LIKE '%" + term + "%'"
rows = con.execute(query).fetchall()

# hardened
query = "SELECT name, score FROM scores WHERE name LIKE ?"
rows = con.execute(query, ("%" + term + "%",)).fetchall()
```

## Skills demonstrated

- Locating and explaining an injection flaw from source
- UNION-based SQL injection mechanics
- Correct remediation (parameterized queries) over fragile input filtering
- Defense in depth: least privilege, input validation, safe error handling
- Verifying a fix with a reproducible test

## Disclaimer

Educational use only. The vulnerable build is intentionally insecure; run it only
on a machine you control, never on a network or public host.
