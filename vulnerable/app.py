"""
Game Leaderboard — VULNERABLE version (intentionally insecure).

This app deliberately contains a SQL injection flaw (CWE-89) in its player
search feature, for security education and portfolio demonstration ONLY.
Run it locally. Do not deploy it or expose it to a network.

The companion app in ../hardened/ is the same application with the flaw fixed.
See ../docs/sql-injection-writeup.md for the analysis.
"""
import sqlite3
from pathlib import Path
from flask import Flask, request, render_template

DB = Path(__file__).with_name("leaderboard.db")
app = Flask(__name__)


def init_db():
    """Create a fresh demo database with a leaderboard and a 'secret' table.

    The `users` table exists to make the impact of the injection concrete:
    a flaw in the *leaderboard* search should never be able to read it.
    """
    if DB.exists():
        DB.unlink()
    con = sqlite3.connect(DB)
    con.executescript(
        """
        CREATE TABLE scores (id INTEGER PRIMARY KEY, name TEXT, score INTEGER);
        CREATE TABLE users  (id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT);

        INSERT INTO scores (name, score) VALUES
            ('Ada', 4200), ('Grace', 3900), ('Alan', 3500),
            ('Katherine', 3100), ('Linus', 2800);

        INSERT INTO users (username, password_hash) VALUES
            ('admin', 'c2VjcmV0LWFkbWluLWhhc2g=');
        """
    )
    con.commit()
    con.close()


def search_players(term):
    """Look up leaderboard entries whose name matches `term`.

    VULNERABLE: the search term is concatenated straight into the SQL string,
    so the input is parsed as SQL code, not treated as data. This is the bug.
    """
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    # --- The vulnerability lives on the next two lines ---
    query = "SELECT name, score FROM scores WHERE name LIKE '%" + term + "%'"
    rows = con.execute(query).fetchall()
    con.close()
    return query, [dict(r) for r in rows]


@app.route("/")
def index():
    term = request.args.get("q", "")
    executed_query, results = (None, [])
    if term:
        try:
            executed_query, results = search_players(term)
        except sqlite3.Error as e:
            executed_query, results = f"SQL error: {e}", []
    return render_template(
        "index.html", term=term, results=results, executed_query=executed_query
    )


if __name__ == "__main__":
    init_db()
    print("VULNERABLE leaderboard running at http://127.0.0.1:5001")
    app.run(host="127.0.0.1", port=5001, debug=False)
