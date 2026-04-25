from flask import Flask, request, jsonify, render_template, session
from datetime import datetime, timedelta
from collections import defaultdict
import hashlib
import os

app = Flask(__name__)
app.secret_key = os.urandom(24)  # Secret key for session management

# ──────────────────────────────────────────────
# CONFIG — tweak these to change lockout rules
# ──────────────────────────────────────────────
MAX_ATTEMPTS  = 5          # Failed attempts before lockout
WINDOW_SECS   = 60         # Time window to count attempts (seconds)
LOCKOUT_SECS  = 300        # How long the lockout lasts (5 minutes)

# ──────────────────────────────────────────────
# FAKE USER DATABASE
# Passwords are stored as SHA-256 hashes (never store plain text!)
# ──────────────────────────────────────────────
def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()

USERS = {
    "alice": hash_password("password123"),
    "bob":   hash_password("securepass!"),
}

# ──────────────────────────────────────────────
# BRUTE-FORCE TRACKER
# Stores failed attempts per IP address:
#   { "192.168.1.1": [datetime1, datetime2, ...] }
# ──────────────────────────────────────────────
failed_attempts = defaultdict(list)
lockouts        = {}   # { "ip": lockout_expiry_datetime }


def get_client_ip() -> str:
    """Get the real IP address of the client."""
    # X-Forwarded-For handles clients behind proxies
    return request.headers.get("X-Forwarded-For", request.remote_addr)


def is_locked_out(ip: str) -> tuple[bool, int]:
    """
    Check if an IP is currently locked out.
    Returns (is_locked, seconds_remaining).
    """
    if ip in lockouts:
        expiry = lockouts[ip]
        if datetime.now() < expiry:
            remaining = int((expiry - datetime.now()).total_seconds())
            return True, remaining
        else:
            # Lockout expired — clean up
            del lockouts[ip]
            failed_attempts[ip] = []
    return False, 0


def record_failed_attempt(ip: str):
    """
    Record a failed login attempt for this IP.
    If they exceed MAX_ATTEMPTS within WINDOW_SECS, lock them out.
    """
    now = datetime.now()
    window_start = now - timedelta(seconds=WINDOW_SECS)

    # Keep only attempts within the current time window
    failed_attempts[ip] = [
        t for t in failed_attempts[ip] if t > window_start
    ]
    failed_attempts[ip].append(now)

    attempt_count = len(failed_attempts[ip])

    print(f"[SECURITY] Failed attempt from {ip} "
          f"({attempt_count}/{MAX_ATTEMPTS} in last {WINDOW_SECS}s)")

    # Trigger lockout if threshold is exceeded
    if attempt_count >= MAX_ATTEMPTS:
        lockouts[ip] = now + timedelta(seconds=LOCKOUT_SECS)
        print(f"[SECURITY] IP {ip} locked out for {LOCKOUT_SECS}s")


def clear_failed_attempts(ip: str):
    """Reset the failed attempt counter after a successful login."""
    failed_attempts[ip] = []
    if ip in lockouts:
        del lockouts[ip]


# ──────────────────────────────────────────────
# ROUTES
# ──────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("login.html")


@app.route("/login", methods=["POST"])
def login():
    ip = get_client_ip()

    # 1. Check if IP is locked out before doing anything else
    locked, seconds_left = is_locked_out(ip)
    if locked:
        return jsonify({
            "success": False,
            "error": "too_many_attempts",
            "message": f"Too many failed attempts. Try again in {seconds_left} seconds.",
            "lockout_remaining": seconds_left
        }), 429   # HTTP 429 = Too Many Requests

    # 2. Parse login credentials from request body
    data     = request.get_json()
    username = data.get("username", "").strip().lower()
    password = data.get("password", "")

    # 3. Basic input validation
    if not username or not password:
        return jsonify({
            "success": False,
            "error": "missing_fields",
            "message": "Username and password are required."
        }), 400

    # 4. Check credentials
    stored_hash = USERS.get(username)

    if stored_hash and stored_hash == hash_password(password):
        # ✅ LOGIN SUCCESS
        clear_failed_attempts(ip)
        session["user"] = username
        print(f"[AUTH] Successful login: {username} from {ip}")
        return jsonify({
            "success": True,
            "message": f"Welcome, {username}!"
        })
    else:
        # ❌ LOGIN FAILED
        record_failed_attempt(ip)

        # Tell the user how many attempts they have left
        attempts_used = len(failed_attempts[ip])
        attempts_left = MAX_ATTEMPTS - attempts_used

        print(f"[AUTH] Failed login for '{username}' from {ip}")

        return jsonify({
            "success": False,
            "error": "invalid_credentials",
            "message": "Invalid username or password.",
            "attempts_left": max(0, attempts_left)
        }), 401   # HTTP 401 = Unauthorized


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return jsonify({"success": True, "message": "Logged out."})


@app.route("/status")
def status():
    """Debug endpoint — shows current lockout state."""
    ip = get_client_ip()
    locked, seconds_left = is_locked_out(ip)
    return jsonify({
        "your_ip":          ip,
        "is_locked_out":    locked,
        "seconds_remaining": seconds_left,
        "recent_failures":  len(failed_attempts.get(ip, [])),
        "max_attempts":     MAX_ATTEMPTS,
        "window_seconds":   WINDOW_SECS,
        "lockout_seconds":  LOCKOUT_SECS,
    })


if __name__ == "__main__":
    print("Starting Flask Login System with Brute-Force Protection")
    print(f"  Rules: {MAX_ATTEMPTS} attempts / {WINDOW_SECS}s → {LOCKOUT_SECS}s lockout")
    app.run(debug=True, port=5001)