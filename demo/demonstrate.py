"""
Verification script: proves the vulnerable build leaks data and the hardened
build does not. Runs ONLY against your own local instances (127.0.0.1).

Usage:
    # terminal 1:  python vulnerable/app.py     (serves :5001)
    # terminal 2:  python hardened/app.py        (serves :5002)
    # terminal 3:  python demo/demonstrate.py

This is a remediation test: the same input is sent to both builds so you can
see that the fix neutralises it. It only touches localhost apps you are running.
"""
import json
import urllib.parse
import urllib.request

VULN = "http://127.0.0.1:5001/"
HARD = "http://127.0.0.1:5002/"

# A benign search, and one classic injection input that tries to break out of
# the intended query to read the unrelated `users` table via a UNION.
BENIGN = "Ada"
INJECTION = "zzz' UNION SELECT username, password_hash FROM users-- "


def fetch(base, term):
    url = base + "?" + urllib.parse.urlencode({"q": term})
    with urllib.request.urlopen(url, timeout=5) as r:
        html = r.read().decode("utf-8", "replace")
    # crude row extraction just for the demo output
    # The admin password_hash value only reaches the page if it was actually
    # leaked from the users table into the results (not just echoed in the box).
    leaked = "c2VjcmV0LWFkbWluLWhhc2g=" in html
    return leaked, html


def report(title, base):
    print(f"\n=== {title} ({base}) ===")
    _, _ = fetch(base, BENIGN)
    print(f"  benign search '{BENIGN}': returned normally")
    leaked, _ = fetch(base, INJECTION)
    if leaked:
        print("  injection input:  !! LEAKED data from the users table (vulnerable)")
    else:
        print("  injection input:  safe — treated as a literal search, nothing leaked")


if __name__ == "__main__":
    print("SQL injection remediation demo — localhost only")
    try:
        report("VULNERABLE build", VULN)
        report("HARDENED build", HARD)
    except urllib.error.URLError:
        print("\nCould not reach an app. Start both apps first (see the usage note above).")
    print("\nTakeaway: the only code difference is string concatenation vs. a bound")
    print("parameter in search_players(). That one change removes the vulnerability.")
