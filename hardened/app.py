"""
Game Leaderboard — HARDENED version.

Identical features to ../vulnerable/app.py, but both flaws are fixed:

  1. SQL injection: search uses a bound query parameter, not string concatenation.
  2. Stored XSS: submitted names are rendered through the template engine's
     automatic HTML escaping (no |safe), so stored markup is shown as text.

See ../docs/ for the before/after analysis.
"""
import sqlite3
from pathlib import Path
from flask import Flask, request, redirect, render_template

DB = Path(__file__).with_name("leaderboard.db")
app = Flask(__name__)


def init_db():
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

    FIXED: the search term is passed as a bound parameter (?). SQLite treats it
    strictly as a value, so it can never change the structure of the query —
    the input is data, never code.
    """
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    # Defense in depth: reject absurdly long input before it reaches the DB.
    if len(term) > 64:
        con.close()
        return "rejected: search term too long", []
    query = "SELECT name, score FROM scores WHERE name LIKE ?"
    rows = con.execute(query, ("%" + term + "%",)).fetchall()
    con.close()
    return query + "   -- bound param: " + repr("%" + term + "%"), [dict(r) for r in rows]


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
    """Add a new score. The name is stored as-is but rendered with automatic
    HTML escaping in the template, so it can never execute as markup. We also
    cap the length as basic input validation.
    """
    name = request.form.get("name", "").strip()[:40]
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
    print("HARDENED leaderboard running at http://127.0.0.1:5002")
    app.run(host="127.0.0.1", port=5002, debug=False)
