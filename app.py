"""secure-flask-lab: a small notes app used to practice finding and fixing
OWASP Top 10 bugs. Run it only on your own machine."""

import os
import sqlite3
from functools import wraps

import requests
from flask import Flask, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
# Read the secret key from the environment. If it's missing, use a random
# one for this run (logins reset when the app restarts).
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or os.urandom(32)
DATABASE = os.environ.get("DATABASE", "lab.db")


# Session cookie hardening (Flask already sets HttpOnly by default)
app.config.update(SESSION_COOKIE_SAMESITE="Lax")

# Content-Security-Policy: only load scripts, styles and images from this app.
# No inline <script>, no onerror= handlers, no javascript: URLs. This is a
# second layer of defense if output escaping is ever missed (CWE-79).
CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


@app.after_request
def set_security_headers(resp):
    resp.headers["Content-Security-Policy"] = CSP
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


# ---------- Database helpers ----------

def get_db():
    """Open one SQLite connection per request and reuse it."""
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row  # rows behave like dicts
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    """Create the tables if they don't exist yet."""
    db = sqlite3.connect(DATABASE)
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id),
            title TEXT NOT NULL,
            body TEXT NOT NULL
        );
        """
    )
    db.commit()
    db.close()


def login_required(view):
    """Send anyone who isn't logged in to the login page."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


# ---------- Accounts ----------

@app.route("/register", methods=["GET", "POST"])
def register():
    error = None
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        if not username or not password:
            error = "Username and password are required."
        else:
            try:
                get_db().execute(
                    "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                    (username, generate_password_hash(password)),
                )
                get_db().commit()
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                error = "That username is taken."
    return render_template("register.html", error=error)


@app.route("/login", methods=["GET", "POST"])
def login():
    # Session 2 makes a vulnerable version of this on the `vulnerable` branch.
    error = None
    if request.method == "POST":
        user = get_db().execute(
            "SELECT * FROM users WHERE username = ?", (request.form["username"],)
        ).fetchone()
        if user and check_password_hash(user["password_hash"], request.form["password"]):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            return redirect(url_for("notes"))
        error = "Wrong username or password."
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---------- Notes ----------

@app.route("/")
@login_required
def notes():
    rows = get_db().execute(
        "SELECT id, title FROM notes WHERE user_id = ? ORDER BY id DESC",
        (session["user_id"],),
    ).fetchall()
    return render_template("notes.html", notes=rows)


@app.route("/notes/new", methods=["POST"])
@login_required
def new_note():
    get_db().execute(
        "INSERT INTO notes (user_id, title, body) VALUES (?, ?, ?)",
        (session["user_id"], request.form["title"], request.form["body"]),
    )
    get_db().commit()
    return redirect(url_for("notes"))


@app.route("/notes/<int:note_id>")
@login_required
def view_note(note_id):
    # FIXED (CWE-639): look the note up by ID *and* owner. Another user's
    # note returns 404 (not 403), so attackers can't even tell it exists.
    note = get_db().execute(
        "SELECT * FROM notes WHERE id = ? AND user_id = ?",
        (note_id, session["user_id"]),
    ).fetchone()
    if note is None:
        return "Note not found", 404
    return render_template("note.html", note=note)


# ---------- Fetch a URL ----------

@app.route("/fetch", methods=["GET", "POST"])
@login_required
def fetch():
    # WARNING: this has no URL restrictions yet. It can reach internal
    # addresses (SSRF). Session 5 adds an allowlist and blocks private IPs.
    result = error = None
    if request.method == "POST":
        try:
            resp = requests.get(request.form["url"], timeout=5)
            result = resp.text[:2000]
        except requests.RequestException as exc:
            error = f"Could not fetch that URL: {exc}"
    return render_template("fetch.html", result=result, error=error)


if __name__ == "__main__":
    init_db()
    # Listen on localhost only. Docker overrides this with HOST=0.0.0.0.
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=5000, debug=False)
