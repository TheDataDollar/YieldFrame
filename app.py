import secrets
import hashlib
import hmac
import json
import os
import re
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import timedelta
from pathlib import Path
from urllib.parse import urlencode
from flask import Flask, g, jsonify, redirect, render_template, request, session, url_for


BASE_DIR = Path(__file__).resolve().parent


def load_local_env_file() -> None:
    """Load key=value pairs from .env in the project folder if present."""
    env_path = BASE_DIR / ".env"
    if not env_path.is_file():
        return
    try:
        for raw_line in env_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = val
    except OSError:
        pass


load_local_env_file()

DB_PATH = Path(os.environ.get("YIELDFRAME_DB_PATH") or (BASE_DIR / "yieldframe.db"))

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("YIELDFRAME_SECRET_KEY") or os.urandom(32).hex()
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=30)


def get_db() -> sqlite3.Connection:
    """Open a per-request SQLite connection with row access by column name."""
    if "db" not in g:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(exception: Exception | None = None) -> None:
    """Close the per-request SQLite connection cleanly."""
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db() -> None:
    """Create the users and workspace tables if they do not already exist."""
    with app.app_context():
        db = get_db()
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                is_lifetime_unlocked INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS user_workspaces (
                user_id INTEGER PRIMARY KEY,
                positions_json TEXT NOT NULL DEFAULT '[]',
                bills_json TEXT NOT NULL DEFAULT '[]',
                support_tickets_json TEXT NOT NULL DEFAULT '[]',
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
            """
        )
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS support_inbox (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                author_email TEXT NOT NULL,
                source_view TEXT NOT NULL DEFAULT 'web',
                category TEXT NOT NULL,
                subject TEXT NOT NULL,
                message TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS checkout_sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                stripe_session_id TEXT NOT NULL UNIQUE,
                user_id INTEGER,
                customer_email TEXT,
                amount_cents INTEGER NOT NULL DEFAULT 1500,
                status TEXT NOT NULL DEFAULT 'pending',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS webhook_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE,
                event_type TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        db.execute("CREATE TABLE IF NOT EXISTS password_resets (token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires INTEGER NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS recovery_limits (scope TEXT NOT NULL, created INTEGER NOT NULL)")
        db.execute("CREATE INDEX IF NOT EXISTS recovery_limits_scope ON recovery_limits(scope, created)")
        if "session_version" not in {r[1] for r in db.execute("PRAGMA table_info(users)")}:
            db.execute("ALTER TABLE users ADD COLUMN session_version INTEGER NOT NULL DEFAULT 0")
        db.commit()


def hash_password(password: str) -> str:
    """Hash a password using PBKDF2-HMAC-SHA256 with a random salt."""
    salt = os.urandom(16).hex()
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return f"{salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored salt$hash value."""
    try:
        salt, expected_hex = stored_hash.split("$", 1)
    except ValueError:
        return False
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return hmac.compare_digest(dk.hex(), expected_hex)


def serialize_user(row: sqlite3.Row | None) -> dict | None:
    """Convert a SQLite user row into a safe JSON payload."""
    if row is None:
        return None
    return {
        "id": row["id"],
        "name": row["name"],
        "email": row["email"],
        "is_lifetime_unlocked": bool(row["is_lifetime_unlocked"]),
    }


def get_current_user() -> sqlite3.Row | None:
    """Return the currently authenticated user row from the session cookie."""
    user_id = session.get("user_id")
    if not user_id:
        return None
    db = get_db()
    user = db.execute("SELECT id, name, email, is_lifetime_unlocked, session_version FROM users WHERE id = ?", (user_id,)).fetchone()
    if user is None or session.get("session_version", 0) != user["session_version"]:
        session.clear()
        return None
    return user


def _safe_json_list(raw_text: str | None) -> list:
    """Parse a JSON list safely, returning an empty list on malformed data."""
    if not raw_text:
        return []
    try:
        parsed = json.loads(raw_text)
        return parsed if isinstance(parsed, list) else []
    except (TypeError, ValueError):
        return []


def ensure_workspace_row(user_id: int) -> sqlite3.Row:
    """Ensure a workspace row exists for the given user and return it."""
    db = get_db()
    row = db.execute(
        "SELECT user_id, positions_json, bills_json, support_tickets_json FROM user_workspaces WHERE user_id = ?",
        (user_id,),
    ).fetchone()
    if row is None:
        db.execute(
            """
            INSERT INTO user_workspaces (user_id, positions_json, bills_json, support_tickets_json)
            VALUES (?, '[]', '[]', '[]')
            """,
            (user_id,),
        )
        db.commit()
        row = db.execute(
            "SELECT user_id, positions_json, bills_json, support_tickets_json FROM user_workspaces WHERE user_id = ?",
            (user_id,),
        ).fetchone()
    return row


def serialize_workspace(user_id: int) -> dict:
    """Return saved positions, bills, and support tickets for a user."""
    row = ensure_workspace_row(user_id)
    return {
        "positions": _safe_json_list(row["positions_json"]),
        "bills": _safe_json_list(row["bills_json"]),
        "supportTickets": _safe_json_list(row["support_tickets_json"]),
    }


def is_mobile_request() -> bool:
    """Detect whether the incoming request comes from a mobile/tablet browser."""
    forced_view = (request.args.get("view") or "").strip().lower()
    if forced_view == "mobile":
        return True
    if forced_view == "desktop":
        return False

    user_agent = (request.headers.get("User-Agent") or "").lower()
    mobile_tokens = (
        "iphone",
        "android",
        "mobile",
        "ipad",
        "ipod",
        "blackberry",
        "opera mini",
        "windows phone",
    )
    return any(token in user_agent for token in mobile_tokens)


def get_stripe_secret_key() -> str:
    """Read the Stripe secret key from environment variables."""
    return (os.environ.get("YIELDFRAME_STRIPE_SECRET_KEY") or os.environ.get("STRIPE_SECRET_KEY") or "").strip()


def get_stripe_webhook_secret() -> str:
    """Read the Stripe webhook signing secret from environment variables."""
    return (os.environ.get("YIELDFRAME_STRIPE_WEBHOOK_SECRET") or os.environ.get("STRIPE_WEBHOOK_SECRET") or "").strip()


def verify_stripe_webhook_signature(raw_body: bytes, sig_header: str, secret: str) -> bool:
    """Verify Stripe-Signature header using HMAC-SHA256 (t=...,v1=...)."""
    if not secret or not sig_header:
        return False
    parts = {}
    for item in sig_header.split(","):
        if "=" in item:
            k, v = item.strip().split("=", 1)
            parts.setdefault(k.strip(), []).append(v.strip())
    timestamps = parts.get("t") or []
    v1_sigs = parts.get("v1") or []
    if not timestamps or not v1_sigs:
        return False
    try:
        ts = int(timestamps[0])
    except ValueError:
        return False
    if abs(int(time.time()) - ts) > 300:
        return False
    signed_payload = f"{ts}.".encode("utf-8") + raw_body
    expected_mac = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(expected_mac, sig) for sig in v1_sigs)


def get_test_coupon_codes() -> set[str]:
    """Return allowed coupon codes for free Lifetime testing (case-insensitive)."""
    extra_raw = (os.environ.get("YIELDFRAME_TEST_COUPONS") or "").strip()
    codes = {"demyis27"}
    if extra_raw:
        for part in extra_raw.split(","):
            clean = part.strip().lower()
            if clean:
                codes.add(clean)
    return codes


def stripe_api_request(method: str, path: str, form_data: dict | None = None) -> tuple[int, dict]:
    """Send an authenticated request to the Stripe REST API."""
    secret_key = get_stripe_secret_key()
    url = f"https://api.stripe.com{path}"
    encoded_body = urlencode(form_data or {}).encode("utf-8") if method != "GET" else None
    req = urllib.request.Request(
        url,
        data=encoded_body,
        headers={
            "Authorization": f"Bearer {secret_key}",
            "Content-Type": "application/x-www-form-urlencoded",
        },
        method=method,
    )
    with urllib.request.urlopen(req, timeout=8) as resp:
        raw = resp.read().decode("utf-8")
        return resp.status, json.loads(raw)


def mark_user_lifetime_unlocked(user_id: int | None, customer_email: str | None = None) -> sqlite3.Row | None:
    """Unlock Lifetime ($15) on the matching user record in SQLite."""
    db = get_db()
    if user_id:
        db.execute("UPDATE users SET is_lifetime_unlocked = 1 WHERE id = ?", (user_id,))
        db.commit()
        return db.execute(
            "SELECT id, name, email, is_lifetime_unlocked FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
    if customer_email:
        clean_email = customer_email.strip().lower()
        db.execute("UPDATE users SET is_lifetime_unlocked = 1 WHERE email = ?", (clean_email,))
        db.commit()
        return db.execute(
            "SELECT id, name, email, is_lifetime_unlocked FROM users WHERE email = ?",
            (clean_email,),
        ).fetchone()
    return None


@app.route("/", methods=["GET"])
def index():
    """Launch signed-in users straight into /app unless ?landing=1 is requested."""
    force_landing = (request.args.get("landing") or "").strip().lower() in ("1", "true", "yes")
    if not force_landing and get_current_user() is not None:
        return redirect(url_for("workspace_app"))
    return render_template("landing.html")


@app.route("/account", methods=["GET"])
def account_page():
    """Serve the YieldFrame sign-up and log-in page, or redirect signed-in users to /app."""
    if get_current_user() is not None:
        return redirect(url_for("workspace_app"))
    return render_template("account.html")


@app.route("/app", methods=["GET"])
def workspace_app():
    """Serve mobile.html on phone browsers and desktop.html on larger screens."""
    template_name = "mobile.html" if is_mobile_request() else "desktop.html"
    return render_template(template_name)


@app.route("/desktop", methods=["GET"])
def desktop_view():
    """Explicitly serve the desktop experience."""
    return render_template("desktop.html")


@app.route("/mobile", methods=["GET"])
def mobile_view():
    """Explicitly serve the mobile experience."""
    return render_template("mobile.html")


@app.route("/api/health", methods=["GET"])
def health():
    """Simple healthcheck endpoint."""
    return jsonify({"status": "ok", "service": "yieldframe"}), 200


@app.route("/api/auth/me", methods=["GET"])
def auth_me():
    """Return the active session user and their saved workspace, or null if guest."""
    user = get_current_user()
    if user is None:
        return jsonify({"user": None, "workspace": None}), 200
    return jsonify({"user": serialize_user(user), "workspace": serialize_workspace(user["id"])}), 200


@app.route("/api/auth/signup", methods=["POST"])
def auth_signup():
    """Create a new account in SQLite and sign the user into a persistent session."""
    payload = request.get_json(silent=True) or {}
    name = (payload.get("name") or "").strip()
    email = (payload.get("email") or "").strip().lower()
    password = payload.get("password") or ""

    if not email or "@" not in email or "." not in email.split("@")[-1]:
        return jsonify({"error": "Please enter a valid email address."}), 400
    if len(password) < 6:
        return jsonify({"error": "Password must be at least 6 characters."}), 400

    display_name = name or email.split("@")[0]
    password_hash = hash_password(password)

    db = get_db()
    try:
        cur = db.execute(
            """
            INSERT INTO users (name, email, password_hash, is_lifetime_unlocked)
            VALUES (?, ?, ?, 0)
            """,
            (display_name, email, password_hash),
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "An account with that email already exists. Try logging in."}), 409

    user_id = cur.lastrowid
    ensure_workspace_row(user_id)
    session.clear()
    session.permanent = True
    session["user_id"] = user_id

    user = db.execute(
        "SELECT id, name, email, is_lifetime_unlocked FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()
    return jsonify({"user": serialize_user(user), "workspace": serialize_workspace(user_id)}), 201


@app.route("/api/auth/login", methods=["POST"])
def auth_login():
    """Authenticate an existing account and start a persistent session."""
    payload = request.get_json(silent=True) or {}
    email = (payload.get("email") or "").strip().lower()
    password = payload.get("password") or ""

    if not email or not password:
        return jsonify({"error": "Email and password are required."}), 400

    db = get_db()
    user = db.execute(
        "SELECT id, name, email, password_hash, is_lifetime_unlocked, session_version FROM users WHERE email = ?",
        (email,),
    ).fetchone()

    if user is None or not verify_password(password, user["password_hash"]):
        return jsonify({"error": "Invalid email or password."}), 401

    ensure_workspace_row(user["id"])
    session.clear()
    session.permanent = True
    session["user_id"] = user["id"]
    session["session_version"] = user["session_version"]
    return jsonify({"user": serialize_user(user), "workspace": serialize_workspace(user["id"])}), 200


@app.route("/api/auth/logout", methods=["POST"])
def auth_logout():
    """Clear the active user session and return the landing page redirect."""
    session.clear()
    return jsonify({"ok": True, "redirect": url_for("index")}), 200


@app.route("/logout", methods=["GET", "POST"])
def logout_redirect():
    """Clear the session and redirect directly to the landing page."""
    session.clear()
    return redirect(url_for("index"))


@app.route("/api/state", methods=["GET", "PUT"])
def workspace_state():
    """Read or save the signed-in user's positions, bills, and support tickets in SQLite."""
    user = get_current_user()
    if user is None:
        return jsonify({"error": "Sign in to sync workspace data with the database."}), 401

    if request.method == "GET":
        return jsonify({"workspace": serialize_workspace(user["id"])}), 200

    payload = request.get_json(silent=True) or {}
    positions = payload.get("positions")
    bills = payload.get("bills")
    support_tickets = payload.get("supportTickets")

    if not isinstance(positions, list):
        positions = []
    if not isinstance(bills, list):
        bills = []
    if not isinstance(support_tickets, list):
        support_tickets = []

    ensure_workspace_row(user["id"])
    db = get_db()
    db.execute(
        """
        UPDATE user_workspaces
        SET positions_json = ?, bills_json = ?, support_tickets_json = ?, updated_at = CURRENT_TIMESTAMP
        WHERE user_id = ?
        """,
        (
            json.dumps(positions[:100]),
            json.dumps(bills[:100]),
            json.dumps(support_tickets[:100]),
            user["id"],
        ),
    )
    db.commit()
    return jsonify({"ok": True, "workspace": serialize_workspace(user["id"])}), 200


@app.route("/api/market/quote", methods=["GET"])
def market_quote():
    """Fetch a current stock/ETF price & estimated monthly dividend from Yahoo Finance with safe fallback."""
    symbol = re.sub(r"[^A-Za-z.\-]", "", (request.args.get("symbol") or "").strip().upper())
    if not symbol:
        return jsonify({"error": "Ticker symbol is required."}), 400

    try:
        fallback_price = max(0.0, float(request.args.get("fallbackPrice") or 0))
    except ValueError:
        fallback_price = 0.0

    try:
        fallback_div_mo = max(0.0, float(request.args.get("fallbackDivMo") or 0))
    except ValueError:
        fallback_div_mo = 0.0

    url = f"https://query1.finance.yahoo.com/v7/finance/quote?symbols={urllib.parse.quote(symbol)}"
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0",
            "Accept": "application/json",
        },
    )

    try:
        with urllib.request.urlopen(req, timeout=4) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        results = ((payload or {}).get("quoteResponse") or {}).get("result") or []
        if results:
            item = results[0]
            live_price = float(item.get("regularMarketPrice") or 0)
            annual_rate = float(
                item.get("trailingAnnualDividendRate")
                or item.get("dividendRate")
                or 0
            )
            est_div_mo = round(annual_rate / 12.0, 4) if annual_rate > 0 else fallback_div_mo
            company_name = item.get("shortName") or item.get("longName") or symbol
            if live_price > 0:
                return jsonify(
                    {
                        "symbol": symbol,
                        "name": company_name,
                        "price": round(live_price, 2),
                        "divPerShareMonth": est_div_mo,
                        "source": "live",
                    }
                ), 200
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, ValueError, json.JSONDecodeError):
        pass

    return jsonify(
        {
            "symbol": symbol,
            "name": symbol,
            "price": round(fallback_price, 2) if fallback_price > 0 else 50.0,
            "divPerShareMonth": round(fallback_div_mo, 4),
            "source": "fallback",
        }
    ), 200


def deliver_support_note_externally(record: dict) -> None:
    """Optionally forward a support note to a configured webhook URL if set."""
    webhook_url = (os.environ.get("YIELDFRAME_SUPPORT_WEBHOOK_URL") or "").strip()
    if not webhook_url:
        return
    try:
        body = json.dumps(record).encode("utf-8")
        req = urllib.request.Request(
            webhook_url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=4):
            pass
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError):
        pass


@app.route("/api/support/tickets", methods=["GET", "POST"])
def support_tickets():
    """List or submit support notes and feature suggestions stored in SQLite."""
    user = get_current_user()
    db = get_db()

    if request.method == "GET":
        if user is not None:
            rows = db.execute(
                """
                SELECT id, category, subject, message, author_email, source_view, created_at
                FROM support_inbox
                WHERE user_id = ? OR LOWER(author_email) = LOWER(?)
                ORDER BY id DESC
                LIMIT 50
                """,
                (user["id"], user["email"]),
            ).fetchall()
        else:
            rows = db.execute(
                """
                SELECT id, category, subject, message, author_email, source_view, created_at
                FROM support_inbox
                WHERE user_id IS NULL
                ORDER BY id DESC
                LIMIT 25
                """
            ).fetchall()

        tickets = [
            {
                "id": f"db-{r['id']}",
                "category": r["category"],
                "subject": r["subject"],
                "message": r["message"],
                "author": r["author_email"],
                "source": r["source_view"],
                "createdAt": r["created_at"],
            }
            for r in rows
        ]
        return jsonify({"tickets": tickets}), 200

    payload = request.get_json(silent=True) or {}
    category = (payload.get("category") or "Issue / Bug").strip()[:60]
    subject = (payload.get("subject") or "").strip()[:160]
    message = (payload.get("message") or "").strip()[:2000]
    source_view = "mobile" if (payload.get("source") or "").strip().lower() == "mobile" else "desktop"

    if not subject or not message:
        return jsonify({"error": "Please include both a summary and details."}), 400

    author_email = user["email"] if user is not None else "Guest"
    user_id = user["id"] if user is not None else None

    cur = db.execute(
        """
        INSERT INTO support_inbox (user_id, author_email, source_view, category, subject, message)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (user_id, author_email, source_view, category, subject, message),
    )
    db.commit()

    created_row = db.execute(
        """
        SELECT id, category, subject, message, author_email, source_view, created_at
        FROM support_inbox
        WHERE id = ?
        """,
        (cur.lastrowid,),
    ).fetchone()

    ticket_payload = {
        "id": f"db-{created_row['id']}",
        "category": created_row["category"],
        "subject": created_row["subject"],
        "message": created_row["message"],
        "author": created_row["author_email"],
        "source": created_row["source_view"],
        "createdAt": created_row["created_at"],
    }
    deliver_support_note_externally(ticket_payload)
    return jsonify({"ok": True, "ticket": ticket_payload}), 201


@app.route("/api/checkout/create-session", methods=["POST"])
def create_checkout_session():
    """Create a $15 Stripe Checkout Session or return a clear setup message if unconfigured."""
    user = get_current_user()
    payload = request.get_json(silent=True) or {}
    source_view = "mobile" if str(payload.get("source") or "").strip().lower() == "mobile" else "desktop"

    secret_key = get_stripe_secret_key()
    if not secret_key:
        return jsonify(
            {
                "configured": False,
                "error": "Stripe checkout is not configured yet. Add YIELDFRAME_STRIPE_SECRET_KEY to your .env file and restart python app.py.",
            }
        ), 503

    base_url = request.host_url.rstrip("/")
    success_url = f"{base_url}/{source_view}?checkout=success&session_id={{CHECKOUT_SESSION_ID}}"
    cancel_url = f"{base_url}/{source_view}?checkout=cancel"

    form_fields = {
        "mode": "payment",
        "success_url": success_url,
        "cancel_url": cancel_url,
        "wallet_options[link][display]": "never",
        "line_items[0][price_data][currency]": "usd",
        "line_items[0][price_data][product_data][name]": "YieldFrame Full Access ($15)",
        "line_items[0][price_data][product_data][description]": "One-time unlock for multiple stocks, Monthly Bills, and Dividend News desk.",
        "line_items[0][price_data][unit_amount]": "1500",
        "line_items[0][quantity]": "1",
    }
    if user is not None and user["email"]:
        form_fields["customer_email"] = user["email"]
        form_fields["client_reference_id"] = str(user["id"])

    try:
        _, session_obj = stripe_api_request("POST", "/v1/checkout/sessions", form_fields)
        checkout_url = session_obj.get("url")
        stripe_session_id = session_obj.get("id")
        if not checkout_url or not stripe_session_id:
            return jsonify({"error": "Stripe did not return a checkout session URL."}), 502

        db = get_db()
        db.execute(
            """
            INSERT OR IGNORE INTO checkout_sessions (stripe_session_id, user_id, customer_email, amount_cents, status)
            VALUES (?, ?, ?, 1500, 'open')
            """,
            (
                stripe_session_id,
                user["id"] if user is not None else None,
                user["email"] if user is not None else None,
            ),
        )
        db.commit()
        return jsonify({"configured": True, "url": checkout_url, "session_id": stripe_session_id}), 200
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, ValueError, json.JSONDecodeError) as exc:
        return jsonify({"error": f"Unable to start Stripe checkout: {exc}"}), 502


@app.route("/api/checkout/verify", methods=["GET"])
def verify_checkout_session():
    """Verify a Stripe Checkout Session was paid before unlocking Lifetime ($15)."""
    stripe_session_id = (request.args.get("session_id") or "").strip()
    if not stripe_session_id or not re.match(r"^cs_[A-Za-z0-9_]+$", stripe_session_id):
        return jsonify({"paid": False, "error": "Missing or invalid checkout session ID."}), 400

    secret_key = get_stripe_secret_key()
    if not secret_key:
        return jsonify({"paid": False, "error": "Stripe secret key is not configured on the server."}), 503

    try:
        _, session_obj = stripe_api_request("GET", f"/v1/checkout/sessions/{urllib.parse.quote(stripe_session_id)}")
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, ValueError, json.JSONDecodeError) as exc:
        return jsonify({"paid": False, "error": f"Unable to verify payment with Stripe: {exc}"}), 502

    payment_status = (session_obj.get("payment_status") or "").strip().lower()
    if payment_status != "paid":
        return jsonify({"paid": False, "payment_status": payment_status or "unpaid"}), 200

    current_user = get_current_user()
    ref_id_raw = str(session_obj.get("client_reference_id") or "").strip()
    target_user_id = int(ref_id_raw) if ref_id_raw.isdigit() else None
    customer_email = ((session_obj.get("customer_details") or {}).get("email") or session_obj.get("customer_email") or "").strip().lower()

    updated_user = mark_user_lifetime_unlocked(target_user_id, customer_email)

    db = get_db()
    db.execute(
        "UPDATE checkout_sessions SET status = 'paid', customer_email = COALESCE(?, customer_email) WHERE stripe_session_id = ?",
        (customer_email or None, stripe_session_id),
    )
    db.commit()

    return jsonify(
        {
            "paid": True,
            "unlocked": True,
            "user": serialize_user(get_current_user()),
        }
    ), 200


@app.route("/api/webhook/stripe", methods=["POST"])
def stripe_webhook():
    """Handle verified Stripe webhook events (e.g. checkout.session.completed) idempotently."""
    webhook_secret = get_stripe_webhook_secret()
    if not webhook_secret:
        return jsonify({"error": "Stripe webhook secret is not configured."}), 503

    raw_body = request.get_data() or b""
    sig_header = request.headers.get("Stripe-Signature") or ""
    if not verify_stripe_webhook_signature(raw_body, sig_header, webhook_secret):
        return jsonify({"error": "Invalid Stripe webhook signature."}), 400

    try:
        event = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError):
        return jsonify({"error": "Invalid JSON webhook payload."}), 400

    event_id = str(event.get("id") or "").strip()
    event_type = str(event.get("type") or "").strip()
    if not event_id:
        return jsonify({"error": "Missing event ID."}), 400

    db = get_db()
    already = db.execute("SELECT id FROM webhook_events WHERE event_id = ?", (event_id,)).fetchone()
    if already is not None:
        return jsonify({"received": True, "duplicate": True}), 200

    db.execute(
        "INSERT INTO webhook_events (event_id, event_type) VALUES (?, ?)",
        (event_id, event_type),
    )

    if event_type == "checkout.session.completed":
        session_obj = ((event.get("data") or {}).get("object") or {})
        payment_status = str(session_obj.get("payment_status") or "").strip().lower()
        if payment_status == "paid":
            stripe_session_id = str(session_obj.get("id") or "").strip()
            ref_raw = str(session_obj.get("client_reference_id") or "").strip()
            target_user_id = int(ref_raw) if ref_raw.isdigit() else None
            customer_email = (
                ((session_obj.get("customer_details") or {}).get("email") or session_obj.get("customer_email") or "")
                .strip()
                .lower()
            )
            if not target_user_id and stripe_session_id:
                row = db.execute(
                    "SELECT user_id FROM checkout_sessions WHERE stripe_session_id = ?",
                    (stripe_session_id,),
                ).fetchone()
                if row and row["user_id"]:
                    target_user_id = int(row["user_id"])

            mark_user_lifetime_unlocked(target_user_id, customer_email or None)
            if stripe_session_id:
                db.execute(
                    """
                    UPDATE checkout_sessions
                    SET status = 'paid', customer_email = COALESCE(?, customer_email)
                    WHERE stripe_session_id = ?
                    """,
                    (customer_email or None, stripe_session_id),
                )

    db.commit()
    return jsonify({"received": True}), 200


@app.route("/api/plan/unlock", methods=["POST"])
def unlock_plan():
    """Reject direct unpaid unlock calls once payment/coupon verification is required."""
    return jsonify(
        {
            "unlocked": False,
            "error": "Full Access ($15) requires a verified Stripe checkout payment or valid coupon code.",
        }
    ), 402


@app.route("/api/coupon/redeem", methods=["POST"])
def redeem_coupon_code():
    """Unlock Lifetime ($15) access for free when a valid coupon code like demyis27 is entered."""
    payload = request.get_json(silent=True) or {}
    code = str(payload.get("code") or "").strip().lower()
    if not code:
        return jsonify({"unlocked": False, "error": "Please enter a coupon code."}), 400

    if code not in get_test_coupon_codes():
        return jsonify({"unlocked": False, "error": "Invalid coupon code."}), 400

    current_user = get_current_user()
    updated_user = mark_user_lifetime_unlocked(current_user["id"] if current_user is not None else None, None)

    return jsonify(
        {
            "unlocked": True,
            "coupon": code,
            "user": serialize_user(updated_user) if updated_user is not None else serialize_user(current_user),
        }
    ), 200



# Password recovery: no reset secrets are stored in plaintext.
def recovery_limit(scope, limit, window):
    db = get_db()
    now = int(time.time())
    db.execute("BEGIN IMMEDIATE")
    db.execute("DELETE FROM recovery_limits WHERE created < ?", (now - 86400,))
    count = db.execute("SELECT COUNT(*) FROM recovery_limits WHERE scope = ? AND created > ?", (scope, now-window)).fetchone()[0]
    if count >= limit:
        db.commit()
        return False
    db.execute("INSERT INTO recovery_limits VALUES (?, ?)", (scope, now))
    db.commit()
    return True


def recovery_scope(kind, value):
    return kind + ':' + hmac.new(app.secret_key.encode() if isinstance(app.secret_key, str) else app.secret_key, value.encode(), hashlib.sha256).hexdigest()


def send_reset_email(email, token):
    origin = os.environ.get("YIELDFRAME_PUBLIC_URL", "").rstrip("/")
    link = origin + "/reset-password#token=" + token
    body = {"from": os.environ["YIELDFRAME_RESET_FROM"], "to": [email], "subject": "Reset your YieldFrame password", "text": "Reset your YieldFrame password using this link (expires in 20 minutes):\n" + link + "\nIf you did not request this, ignore this email."}
    req = urllib.request.Request("https://api.resend.com/emails", data=json.dumps(body).encode(), headers={"Authorization": "Bearer " + os.environ["RESEND_API_KEY"], "Content-Type": "application/json", "User-Agent": "YieldFrame/1.0"}, method="POST")
    with urllib.request.urlopen(req, timeout=8) as response:
        response.read()


@app.route("/reset-password")
def reset_password_page():
    response = app.make_response(render_template("reset_password.html"))
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@app.post("/api/auth/password-reset/request")
def request_password_reset():
    payload = request.get_json(silent=True)
    payload = payload if isinstance(payload, dict) else {}
    email = str(payload.get("email") or "").strip().lower()[:254]
    if not email:
        user = get_current_user()
        email = user["email"] if user else ""
    if not all(os.environ.get(k) for k in ("RESEND_API_KEY", "YIELDFRAME_RESET_FROM", "YIELDFRAME_PUBLIC_URL")) or not os.environ.get("YIELDFRAME_PUBLIC_URL", "").startswith("https://"):
        return jsonify(error="Password recovery is temporarily unavailable."), 503
    generic = {"success": True, "message": "If an account matches, a reset link will be sent. Check your inbox and spam folder."}
    if not recovery_limit(recovery_scope("request-ip", request.remote_addr or "unknown"), 20, 3600):
        return jsonify(error="Too many requests. Please try again later."), 429
    if not recovery_limit(recovery_scope("email", email), 3, 3600):
        return jsonify(generic)
    db = get_db()
    user = db.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
    if user:
        token = secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode()).hexdigest()
        db.execute("DELETE FROM password_resets WHERE expires <= ?", (int(time.time()),))
        db.execute("INSERT INTO password_resets VALUES (?, ?, ?)", (digest, user["id"], int(time.time())+1200))
        db.commit()
        try:
            send_reset_email(email, token)
        except Exception:
            db.execute("DELETE FROM password_resets WHERE token_hash = ?", (digest,))
            db.commit()
            app.logger.warning("Password reset delivery failed")
    return jsonify(generic)


@app.post("/api/auth/password-reset/confirm")
def confirm_password_reset():
    payload = request.get_json(silent=True)
    payload = payload if isinstance(payload, dict) else {}
    token, password = payload.get("token"), payload.get("password")
    if not recovery_limit(recovery_scope("confirm-ip", request.remote_addr or "unknown"), 30, 3600):
        return jsonify(error="Too many attempts. Try again later."), 429
    if not isinstance(password, str) or not 12 <= len(password) <= 128:
        return jsonify(error="Choose a password between 12 and 128 characters."), 400
    if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
        return jsonify(error="Invalid or expired reset link."), 400
    digest = hashlib.sha256(token.encode()).hexdigest()
    new_hash = hash_password(password)
    db = get_db()
    db.execute("BEGIN IMMEDIATE")
    row = db.execute("SELECT user_id FROM password_resets WHERE token_hash = ? AND expires > ?", (digest, int(time.time()))).fetchone()
    if not row:
        db.rollback()
        return jsonify(error="Invalid or expired reset link."), 400
    db.execute("UPDATE users SET password_hash = ?, session_version = session_version + 1 WHERE id = ?", (new_hash, row["user_id"]))
    db.execute("DELETE FROM password_resets WHERE user_id = ?", (row["user_id"],))
    db.commit()
    session.clear()
    return jsonify(success=True, message="Password updated. Please sign in again.")


init_db()


if __name__ == "__main__":
    host = os.environ.get("YIELDFRAME_HOST", "0.0.0.0")
    port = int(os.environ.get("YIELDFRAME_PORT", "5000"))
    debug = os.environ.get("YIELDFRAME_DEBUG", "1").strip() in ("1", "true", "True")
    app.run(host=host, port=port, debug=debug)



