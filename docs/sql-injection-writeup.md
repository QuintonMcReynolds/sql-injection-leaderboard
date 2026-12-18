# SQL Injection: a leaderboard, broken and fixed

**Vulnerability:** SQL Injection
**OWASP Top 10:** A03:2021 — Injection
**CWE:** CWE-89

## Summary

This project is a small game leaderboard web app (Flask + SQLite) built in two
versions. The vulnerable version lets an attacker read data from a table the
leaderboard should never touch — a `users` table containing an admin password
hash — by abusing the player-search box. The hardened version closes the hole
with a one-line change. The point is to show not just that the bug exists, but
*why* it exists and *how* to fix it correctly.

## The feature

Players search the leaderboard by name. The app runs a `LIKE` query and shows
matching rows. Nothing about that feature is supposed to expose user accounts.

## The flaw

In the vulnerable build, `search_players()` builds its query by gluing the
user's input directly into the SQL string:

```python
query = "SELECT name, score FROM scores WHERE name LIKE '%" + term + "%'"
```

Because the input becomes part of the command text, a crafted value can close
the string early and append attacker-controlled SQL. A `UNION SELECT` against
the `users` table makes the account data come back disguised as leaderboard
rows. The injection input used in the demo:

```
zzz' UNION SELECT username, password_hash FROM users--
```

- `zzz'` ends the intended `LIKE` string so what follows is read as SQL.
- `UNION SELECT username, password_hash FROM users` appends a second result set
  from an unrelated table, matching the two-column shape of the original query.
- `--` comments out the rest of the original query so it stays valid.

Result: the admin username and password hash are returned to an unauthenticated
visitor through a search box.

## The fix

The hardened build changes the query to use a **bound parameter** and passes the
input as a value, never as code:

```python
query = "SELECT name, score FROM scores WHERE name LIKE ?"
rows = con.execute(query, ("%" + term + "%",)).fetchall()
```

Now the database treats the entire input as a literal string to match against
`name`. The `UNION ... --` payload is searched for as if it were a player's
name, matches nothing, and returns zero rows. The structure of the query can no
longer be changed by input.

### Why this is the right fix (not just escaping)

Parameterized queries (prepared statements) separate code from data at the
database driver level. That is categorically stronger than trying to filter or
escape "bad characters," which is easy to get wrong and easy to bypass.

## Defense in depth

The fix above removes the vulnerability. These reduce blast radius if something
else goes wrong:

- **Least privilege:** the app's database account shouldn't be able to read the
  `users` table at all from the leaderboard context.
- **Input validation:** the hardened build also rejects absurdly long search
  terms. Allow-listing expected formats is good practice where the shape is known.
- **Generic errors:** never return raw database errors to the client.

## Proving the fix

`demo/demonstrate.py` sends the same benign and injection inputs to both running
builds and reports which one leaks. Expected output:

```
VULNERABLE build:  injection input -> LEAKED data from the users table
HARDENED build:    injection input -> safe, nothing leaked
```

## What this demonstrates

- Reading code to locate and explain an injection flaw
- Understanding the mechanics of a UNION-based SQL injection
- Applying the correct, industry-standard remediation
- Verifying a fix rather than assuming it

## References

- OWASP SQL Injection Prevention Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html
- CWE-89 — https://cwe.mitre.org/data/definitions/89.html
- PortSwigger SQL injection — https://portswigger.net/web-security/sql-injection
