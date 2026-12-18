"""
Game Leaderboard — HARDENED version.

Identical features to ../vulnerable/app.py, but the SQL injection flaw is fixed.
The single important change is in search_players(): user input is bound as a
query *parameter* instead of being concatenated into the SQL string.

See ../docs/sql-injection-writeup.md for the before/after analysis.
"""
import sqlite3
from pathlib import Path
from flask import Flask, request, render_template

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
    print("HARDENED leaderboard running at http://127.0.0.1:5002")
    app.run(host="127.0.0.1", port=5002, debug=False)
