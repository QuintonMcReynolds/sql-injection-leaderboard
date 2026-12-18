"""
Game Leaderboard — VULNERABLE version (intentionally insecure).

This app deliberately contains TWO flaws, for security education and portfolio
demonstration ONLY. Run it locally. Do not deploy it or expose it to a network.

  1. SQL injection (CWE-89) in the player search feature.
  2. Stored XSS (CWE-79) in score submission: a submitted player name is stored
     and later rendered as raw HTML.

The companion app in ../hardened/ is the same application with both flaws fixed.
See ../docs/ for the analysis.
"""
import sqlite3
from pathlib import Path
from flask import Flask, request, redirect, render_template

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


def all_scores():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    rows = con.execute(
        "SELECT name, score FROM scores ORDER BY score DESC"
    ).fetchall()
    con.close()
    return [dict(r) for r in rows]


@app.route("/submit", methods=["POST"])
def submit():
    """Add a new score. VULNERABLE: the name is stored and later rendered as raw
    HTML (see index.html), so a name containing markup becomes stored XSS.
    (This insert *is* parameterized — the submit path is not where the SQLi is.)
    """
    name = request.form.get("name", "").strip()
    score = request.form.get("score", "0").strip()
    if name:
        con = sqlite3.connect(DB)
        con.execute(
            "INSERT INTO scores (name, score) VALUES (?, ?)",
            (name, int(score) if score.isdigit() else 0),
        )
        con.commit()
        con.close()
    return redirect("/")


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
        "index.html",
        term=term,
        results=results,
        executed_query=executed_query,
        board=all_scores(),
    )


if __name__ == "__main__":
    init_db()
    print("VULNERABLE leaderboard running at http://127.0.0.1:5001")
    app.run(host="127.0.0.1", port=5001, debug=False)
