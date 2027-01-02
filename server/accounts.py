# SPDX-License-Identifier: Apache-2.0
"""Dashboard authentication, access control and local account administration."""
import hashlib
import hmac
import re
import secrets
import sqlite3
from datetime import timedelta
from urllib.parse import parse_qsl, urlencode

from flask import Response, abort, g, redirect, render_template, request, session, url_for
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
 username TEXT PRIMARY KEY CHECK(username != 'admin'),
 password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','viewer')),
 enabled INTEGER NOT NULL CHECK(enabled IN (0,1)));
CREATE TABLE IF NOT EXISTS user_events (
 created TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS login_sessions (
 digest TEXT PRIMARY KEY, username TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS login_user ON login_sessions(username);
"""
USERNAME = re.compile(r"[a-z][a-z0-9._-]{0,47}")
ROLES = {"viewer": "Read-only", "admin": "Administrator"}
READ_ONLY = {"dashboard", "compliance_dashboard", "health_advisor", "vendor_overview", "risk_dashboard", "host_detail", "history", "history_csv", "advisory_explorer",
             "advisory_csv", "notifications", "notification_state", "patch_sla", "static"}
PUBLIC = {"report_api", "register_api", "health", "site_icon"}
LIFETIME = timedelta(hours=12)


def register(app, db, signing_key):
    app.secret_key = hmac.digest(signing_key, b"erratalens browser sessions", "sha256")
    app.config.update(SESSION_COOKIE_NAME="erratalens", SESSION_COOKIE_SECURE=True,
                      SESSION_COOKIE_SAMESITE="Lax", PERMANENT_SESSION_LIFETIME=LIFETIME)

    def lookup(name):
        return db().execute("SELECT * FROM users WHERE username=?", (name,)).fetchone()

    def authenticate(name, password):
        if name == "admin":
            if hmac.compare_digest(password.encode(), signing_key):
                return {"username": "admin", "role": "admin", "enabled": 1}
        elif USERNAME.fullmatch(name) and len(password) <= 256:
            user = lookup(name)
            if user and user["enabled"] and check_password_hash(user["password_hash"], password):
                return user
        return None

    def now():
        return int(app.config["NOW"]().timestamp())

    def session_id():
        return hashlib.sha256(session["sid"].encode()).hexdigest()

    def current_user():
        if "sid" not in session:
            return None
        row = db().execute("SELECT username FROM login_sessions WHERE digest=? AND expires>?",
                           (session_id(), now())).fetchone()
        if row:
            if row["username"] == "admin":
                return {"username": "admin", "role": "admin"}
            user = lookup(row["username"])
            if user and user["enabled"]:
                return user
        session.clear()
        return None

    def csrf(action, target=""):
        identity = session.get("sid") or session.get("login_nonce") or g.username
        return hmac.new(signing_key, f"user/{identity}/{action}/{target}".encode(), "sha256").hexdigest()

    def verify(action, target=""):
        if not hmac.compare_digest(request.form.get("token", "").encode(), csrf(action, target).encode()):
            abort(403)

    @app.before_request
    def protect():
        if request.endpoint in PUBLIC:
            return
        if app.config["DEMO"]:
            if request.remote_addr not in ("127.0.0.1", "::1") or request.endpoint in {
                    "login", "logout", "account", "users", "review_finding", "edit_user", "login_css"}:
                abort(403)
            return
        if request.endpoint in {"login", "login_css"}:
            return
        auth = request.authorization
        # Browsers can silently resend cached Basic credentials after logout.
        # Keep dashboard navigation and its subrequests on revocable sessions.
        html = "text/html" in request.headers.get("Accept", "")
        browser = request.endpoint != "enrollment_api" and (html or "Sec-Fetch-Mode" in request.headers)
        user = None
        if browser:
            user = current_user()
        elif auth and auth.type == "basic":
            user = authenticate(auth.username or "", auth.password or "")
        elif not request.headers.get("Authorization") and request.endpoint != "enrollment_api":
            user = current_user()
        if not user:
            if browser and request.endpoint == "logout":
                return redirect(url_for("login"), code=303)
            if (request.method == "GET" and html
                    and request.endpoint not in {"static", "notification_state"}):
                return redirect(url_for("login", next=request.full_path.rstrip("?")))
            if browser or request.endpoint == "notification_state":
                return Response("Authentication required", 401)
            return Response("Authentication required", 401, {"WWW-Authenticate": 'Basic realm="ErrataLens"'})
        g.username = user["username"]
        g.is_admin = user["role"] == "admin"
        if not g.is_admin and request.endpoint not in {"account", "logout"}:
            if request.method not in {"GET", "HEAD"} or request.endpoint not in READ_ONLY:
                abort(403)

    @app.context_processor
    def account_context():
        return dict(user_token=csrf, roles=ROLES)

    @app.get("/login.css")
    def login_css():
        return app.send_static_file("style.css")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        session.setdefault("login_nonce", secrets.token_urlsafe(24))
        if request.method == "GET":
            return render_template("login.html")
        verify("login")
        name = request.form.get("username", "").strip().lower()
        user = authenticate(name, request.form.get("password", ""))
        if not user:
            return render_template("login.html", error="Invalid username or password."), 401
        with db() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if name != "admin" and user != lookup(name):
                abort(403)
            conn.execute("DELETE FROM login_sessions WHERE expires<=?", (now(),))
            if "sid" in session:
                conn.execute("DELETE FROM login_sessions WHERE digest=?", (session_id(),))
            session.clear()
            session["sid"] = secrets.token_urlsafe(32)
            conn.execute("INSERT INTO login_sessions VALUES (?,?,?)",
                         (session_id(), name, now() + int(LIFETIME.total_seconds())))
        return redirect(login_destination(), code=303)

    def login_destination():
        # Rebuild a registered GET route. Keep filters separate from routing
        # parameters so a query string cannot change the destination.
        dest = request.args.get("next", "")
        if not dest.startswith("/") or dest.startswith("//") or "\\" in dest or not dest.isprintable():
            return url_for("dashboard")
        path, _, query = dest.partition("?")
        try:
            endpoint, values = app.url_map.bind("").match(path, method="GET")
        except HTTPException:
            return url_for("dashboard")
        if endpoint in PUBLIC or endpoint in {"login", "login_css"}:
            return url_for("dashboard")
        route = url_for(endpoint, **values)
        filters = urlencode(parse_qsl(query, keep_blank_values=True))
        return route + "?" + filters if filters else route

    @app.post("/logout")
    def logout():
        verify("logout")
        if "sid" in session:
            with db() as conn:
                conn.execute("DELETE FROM login_sessions WHERE digest=?", (session_id(),))
        session.clear()
        return redirect(url_for("login"), code=303)

    def audit(action, name):
        db().execute("INSERT INTO user_events VALUES (?,?,?,?)",
                     (app.config["NOW"]().isoformat(), g.username, action, name))

    def password_hash():
        value = request.form.get("password", "")
        if not 16 <= len(value) <= 256 or not value.strip():
            raise ValueError("Use a password of 16 to 256 characters.")
        if value != request.form.get("confirm"):
            raise ValueError("Passwords do not match.")
        return generate_password_hash(value, method="scrypt:32768:8:1")

    @app.route("/account", methods=["GET", "POST"])
    def account():
        if request.method == "GET":
            return render_template("account.html")
        verify("password")
        if g.username == "admin":
            abort(403)
        user = authenticate(g.username, request.form.get("current", ""))
        if not user:
            return render_template("account.html", error="Incorrect current password."), 400
        try:
            new_hash = password_hash()
        except ValueError as exc:
            return render_template("account.html", error=str(exc)), 400
        with db() as conn:
            if not conn.execute("UPDATE users SET password_hash=? WHERE username=? AND password_hash=?",
                                (new_hash, g.username, user["password_hash"])).rowcount:
                abort(409)
            conn.execute("DELETE FROM login_sessions WHERE username=?", (g.username,))
            audit("Changed own password", g.username)
        session.clear()
        return redirect(url_for("login", changed=1), code=303)

    @app.route("/users", methods=["GET", "POST"])
    def users():
        def page(error=None):
            rows = db().execute("SELECT username, role, enabled FROM users ORDER BY username")
            events = db().execute("SELECT * FROM user_events ORDER BY rowid DESC LIMIT 50")
            return render_template("users.html", accounts=rows, events=events, error=error)

        if request.method == "GET":
            return page()
        verify("create")
        name = request.form.get("username", "").lower().strip()
        role = request.form.get("role")
        if not USERNAME.fullmatch(name) or name == "admin":
            return page("Choose a valid username other than admin."), 400
        if role not in ROLES:
            abort(400)
        try:
            hashed = password_hash()
            with db() as conn:
                conn.execute("INSERT INTO users VALUES (?,?,?,1)", (name, hashed, role))
                audit("Created " + ROLES[role], name)
        except ValueError as exc:
            return page(str(exc)), 400
        except sqlite3.IntegrityError:
            return page("That username already exists."), 409
        return redirect(url_for("users"), code=303)

    @app.route("/users/<name>/<any(role,disable,enable,reset,delete):action>", methods=["GET", "POST"])
    def edit_user(name, action):
        if name in ("admin", g.username):
            abort(403)
        user = lookup(name)
        if not user:
            abort(404)

        # A confirmation from an old tab must not apply to a replacement account.
        target = f"{name}/{user['password_hash']}/{user['role']}/{user['enabled']}"

        def page(error=None):
            return render_template("edit_user.html", username=name, role=user["role"],
                                   action=action, token=csrf(action, target), error=error)

        if request.method == "GET":
            return page()
        verify(action, target)
        message = {"enable": "Enabled", "disable": "Disabled", "delete": "Deleted",
                   "reset": "Reset password", "role": "Changed role"}[action]
        if action == "reset":
            try:
                hashed = password_hash()
            except ValueError as exc:
                return page(str(exc)), 400
        with db() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if lookup(name) != user:
                abort(409)
            if action == "role":
                role = request.form.get("role")
                if role not in ROLES:
                    abort(400)
                conn.execute("UPDATE users SET role=? WHERE username=?", (role, name))
                message += " to " + ROLES[role]
            elif action == "reset":
                conn.execute("UPDATE users SET password_hash=? WHERE username=?", (hashed, name))
            elif action == "delete":
                conn.execute("DELETE FROM users WHERE username=?", (name,))
            else:
                conn.execute("UPDATE users SET enabled=? WHERE username=?", (action == "enable", name))
            conn.execute("DELETE FROM login_sessions WHERE username=?", (name,))
            audit(message, name)
        return redirect(url_for("users"), code=303)
