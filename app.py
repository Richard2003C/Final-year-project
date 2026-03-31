"""
Secure AI-Based Voting System
================================
Backend: Python Flask
Face Recognition: OpenCV + face_recognition
Fingerprint: Hardware (pyserial) with Start Button
Database: SQLite
Auth: bcrypt password hashing + session management
"""

import os
import base64
import sqlite3
import numpy as np
from functools import wraps

import serial
import cv2
import face_recognition
import bcrypt
from flask import (
    Flask, render_template, request, redirect,
    url_for, session, jsonify, flash
)

# ─────────────────────────────────────────────
# App Configuration
# ─────────────────────────────────────────────
app = Flask(__name__)
app.secret_key = "SECURE_VOTING_SECRET_KEY_2024"  # Change in production

DATABASE = "database.db"
FACE_DATA_DIR = "face_data"
ADMIN_EMAIL = "admin@vote.com"
ADMIN_PASSWORD = "Admin@1234"

# Change this to your actual COM port (e.g., "/dev/ttyUSB0" for Linux/Mac)
SERIAL_PORT = "COM5"
BAUD_RATE = 9600

os.makedirs(FACE_DATA_DIR, exist_ok=True)

# ─────────────────────────────────────────────
# Political Parties
# ─────────────────────────────────────────────
PARTIES = [
    {"id": 1, "name": "Progressive Alliance",   "symbol": "🌟", "color": "#2196F3"},
    {"id": 2, "name": "Green Future Party",      "symbol": "🌿", "color": "#4CAF50"},
    {"id": 3, "name": "United Democratic Front", "symbol": "🦅", "color": "#FF9800"},
    {"id": 4, "name": "People's Republic Party", "symbol": "⚡", "color": "#9C27B0"},
    {"id": 5, "name": "National Reform Union",   "symbol": "🔱", "color": "#F44336"},
]

# ─────────────────────────────────────────────
# Database Helpers
# ─────────────────────────────────────────────
def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id               INTEGER PRIMARY KEY AUTOINCREMENT,
                name             TEXT    NOT NULL,
                email            TEXT    UNIQUE NOT NULL,
                password_hash    TEXT    NOT NULL,
                fingerprint_id   TEXT    NOT NULL,
                face_image_path  TEXT,
                has_voted        INTEGER DEFAULT 0,
                voted_party      INTEGER DEFAULT NULL,
                created_at       TEXT    DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS votes (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id   INTEGER NOT NULL,
                party_id  INTEGER NOT NULL,
                voted_at  TEXT    DEFAULT (datetime('now')),
                FOREIGN KEY (user_id) REFERENCES users(id)
            );
        """)
    print("[DB] Database initialised.")


# ─────────────────────────────────────────────
# Auth Decorators
# ─────────────────────────────────────────────
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in first.", "warning")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


def fingerprint_required(f):
    """Ensure fingerprint is verified before accessing vote page."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("fingerprint_verified"):
            flash("Please complete fingerprint verification.", "warning")
            return redirect(url_for("fingerprint_page"))
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("is_admin"):
            flash("Admin access required.", "danger")
            return redirect(url_for("admin_login"))
        return f(*args, **kwargs)
    return decorated


# ─────────────────────────────────────────────
# Face Recognition Helpers
# ─────────────────────────────────────────────
def save_face_image(base64_img: str, user_email: str):
    """Decode base64 webcam snapshot and save as JPEG."""
    try:
        header, data = base64_img.split(",", 1)
        img_bytes = base64.b64decode(data)
        nparr = np.frombuffer(img_bytes, np.uint8)
        img = cv2.imdecode(nparr, cv2.IMREAD_COLOR)
        safe_email = user_email.replace("@", "_").replace(".", "_")
        path = os.path.join(FACE_DATA_DIR, f"{safe_email}.jpg")
        cv2.imwrite(path, img)
        return path
    except Exception as e:
        print(f"[FACE] save_face_image error: {e}")
        return None


def verify_face(base64_img: str, stored_path: str) -> bool:
    """Compare live webcam face with stored face image."""
    try:
        header, data = base64_img.split(",", 1)
        img_bytes = base64.b64decode(data)
        nparr = np.frombuffer(img_bytes, np.uint8)
        live_img = cv2.imdecode(nparr, cv2.IMREAD_COLOR)
        live_rgb = cv2.cvtColor(live_img, cv2.COLOR_BGR2RGB)

        stored_img = face_recognition.load_image_file(stored_path)
        live_encodings = face_recognition.face_encodings(live_rgb)
        stored_encodings = face_recognition.face_encodings(stored_img)

        if not live_encodings or not stored_encodings:
            return False

        results = face_recognition.compare_faces(
            [stored_encodings[0]], live_encodings[0], tolerance=0.55
        )
        return results[0]
    except Exception as e:
        print(f"[FACE] verify_face error: {e}")
        return False


# ─────────────────────────────────────────────
# Fingerprint Hardware Helper
# ─────────────────────────────────────────────
def get_fingerprint_from_hardware():
    """
    Read fingerprint ID from hardware via serial port.
    Returns fingerprint ID string or None if failed.
    """
    try:
        ser = serial.Serial(SERIAL_PORT, BAUD_RATE, timeout=10)
        print("[FP] Waiting for fingerprint from hardware...")
        fingerprint_id = ser.readline().decode().strip()
        ser.close()

        if not fingerprint_id:
            print("[FP] No data received from hardware.")
            return None

        print(f"[FP] Received Fingerprint ID: {fingerprint_id}")
        return fingerprint_id

    except serial.SerialException as e:
        print(f"[FP] Serial port error: {e}")
        return None
    except Exception as e:
        print(f"[FP] Hardware error: {e}")
        return None


# ─────────────────────────────────────────────
# Routes – Index
# ─────────────────────────────────────────────
@app.route("/")
def index():
    return redirect(url_for("login"))


# ─────────────────────────────────────────────
# Routes – Registration
# ─────────────────────────────────────────────
@app.route("/register", methods=["GET"])
def register():
    return render_template("register.html")


@app.route("/api/register", methods=["POST"])
def api_register():
    """Handle JSON registration payload from the frontend."""
    data           = request.get_json(force=True)
    name           = data.get("name", "").strip()
    email          = data.get("email", "").strip().lower()
    password       = data.get("password", "")
    fingerprint_id = data.get("fingerprint_id", "").strip()
    face_image     = data.get("face_image", "")

    # Validation
    if not all([name, email, password, fingerprint_id, face_image]):
        return jsonify({"success": False, "message": "All fields are required."}), 400

    # Check duplicate email
    with get_db() as conn:
        existing = conn.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone()
        if existing:
            return jsonify({"success": False, "message": "Email already registered."}), 400

    # Save face image
    face_path = save_face_image(face_image, email)
    if not face_path:
        return jsonify({"success": False, "message": "Could not process face image."}), 400

    # Verify face is detectable
    stored_img = face_recognition.load_image_file(face_path)
    if not face_recognition.face_encodings(stored_img):
        os.remove(face_path)
        return jsonify({"success": False, "message": "No face detected. Please retake the photo."}), 400

    # Hash password
    pw_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()

    # Store user
    with get_db() as conn:
        conn.execute(
            "INSERT INTO users (name, email, password_hash, fingerprint_id, face_image_path) VALUES (?,?,?,?,?)",
            (name, email, pw_hash, fingerprint_id, face_path)
        )
        conn.commit()

    return jsonify({"success": True, "message": "Registration successful! Please log in."})


# ─────────────────────────────────────────────
# Routes – Login (Email + Face)
# ─────────────────────────────────────────────
@app.route("/login", methods=["GET"])
def login():
    if "user_id" in session and session.get("fingerprint_verified"):
        return redirect(url_for("vote"))
    return render_template("login.html")


@app.route("/api/login", methods=["POST"])
def api_login():
    """Step 1: Verify email + face. Sets session but fingerprint still pending."""
    data       = request.get_json(force=True)
    email      = data.get("email", "").strip().lower()
    face_image = data.get("face_image", "")

    if not email or not face_image:
        return jsonify({"success": False, "message": "Email and face image required."}), 400

    # Get user
    with get_db() as conn:
        user = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()

    if not user:
        return jsonify({"success": False, "message": "User not found."}), 404

    # Face Recognition
    face_match = verify_face(face_image, user["face_image_path"])
    if not face_match:
        return jsonify({"success": False, "message": "Face not matched. Please try again."}), 401

    # Face OK – store session, fingerprint pending
    session["user_id"]             = user["id"]
    session["user_name"]           = user["name"]
    session["user_email"]          = user["email"]
    session["has_voted"]           = bool(user["has_voted"])
    session["fingerprint_verified"] = False  # will be set after fingerprint step

    return jsonify({"success": True, "message": "Face verified! Proceed to fingerprint."})


# ─────────────────────────────────────────────
# Routes – Fingerprint Verification
# ─────────────────────────────────────────────
@app.route("/fingerprint", methods=["GET"])
@login_required
def fingerprint_page():
    """Show fingerprint scan page."""
    if session.get("fingerprint_verified"):
        return redirect(url_for("vote"))
    return render_template("fingerprint.html", user_name=session.get("user_name"))


@app.route("/api/fingerprint", methods=["POST"])
@login_required
def api_fingerprint():
    """
    Step 2: Called when user clicks 'Start Scan'.
    Waits for hardware data, matches with DB, then allows vote access.
    """
    # Read from hardware (blocks until data received or timeout)
    fingerprint_id = get_fingerprint_from_hardware()

    if not fingerprint_id:
        return jsonify({
            "success": False,
            "message": "No fingerprint data received. Please place your finger and try again."
        }), 500

    # Get stored fingerprint from DB
    with get_db() as conn:
        user = conn.execute(
            "SELECT fingerprint_id FROM users WHERE id=?",
            (session["user_id"],)
        ).fetchone()

    # Compare
    if fingerprint_id != user["fingerprint_id"]:
        return jsonify({
            "success": False,
            "message": "Fingerprint mismatch! Authentication failed."
        }), 401

    # ✅ Fingerprint matched
    session["fingerprint_verified"] = True
    return jsonify({"success": True, "message": "Fingerprint verified! Redirecting to voting..."})


# ─────────────────────────────────────────────
# Routes – Voting
# ─────────────────────────────────────────────
@app.route("/vote", methods=["GET"])
@login_required
@fingerprint_required
def vote():
    return render_template(
        "vote.html",
        parties=PARTIES,
        user_name=session.get("user_name"),
        has_voted=session.get("has_voted", False)
    )


@app.route("/api/vote", methods=["POST"])
@login_required
@fingerprint_required
def api_vote():
    data     = request.get_json(force=True)
    party_id = data.get("party_id")

    if party_id not in [p["id"] for p in PARTIES]:
        return jsonify({"success": False, "message": "Invalid party selection."}), 400

    with get_db() as conn:
        user = conn.execute(
            "SELECT has_voted FROM users WHERE id=?",
            (session["user_id"],)
        ).fetchone()

        if user["has_voted"]:
            return jsonify({"success": False, "message": "You have already voted!"}), 403

        # Record vote
        conn.execute(
            "INSERT INTO votes (user_id, party_id) VALUES (?,?)",
            (session["user_id"], party_id)
        )
        conn.execute(
            "UPDATE users SET has_voted=1, voted_party=? WHERE id=?",
            (party_id, session["user_id"])
        )
        conn.commit()

    session["has_voted"] = True
    party_name = next(p["name"] for p in PARTIES if p["id"] == party_id)
    return jsonify({"success": True, "message": f"✅ Vote cast for {party_name}!"})


# ─────────────────────────────────────────────
# Routes – Logout
# ─────────────────────────────────────────────
@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out successfully.", "info")
    return redirect(url_for("login"))


# ─────────────────────────────────────────────
# Routes – Admin
# ─────────────────────────────────────────────
@app.route("/admin/login", methods=["GET"])
def admin_login():
    return render_template("admin_login.html")


@app.route("/admin/login", methods=["POST"])
def admin_login_post():
    email    = request.form.get("email", "").strip()
    password = request.form.get("password", "")
    if email == ADMIN_EMAIL and password == ADMIN_PASSWORD:
        session["is_admin"]    = True
        session["admin_email"] = email
        return redirect(url_for("admin_dashboard"))
    flash("Invalid admin credentials.", "danger")
    return redirect(url_for("admin_login"))


@app.route("/admin/dashboard")
@admin_required
def admin_dashboard():
    with get_db() as conn:
        total_users    = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        total_votes    = conn.execute("SELECT COUNT(*) FROM votes").fetchone()[0]
        votes_by_party = conn.execute(
            "SELECT party_id, COUNT(*) as cnt FROM votes GROUP BY party_id"
        ).fetchall()

    vote_map = {row["party_id"]: row["cnt"] for row in votes_by_party}
    party_results = [{**p, "votes": vote_map.get(p["id"], 0)} for p in PARTIES]

    return render_template(
        "admin.html",
        total_users=total_users,
        total_votes=total_votes,
        parties=party_results
    )


@app.route("/admin/logout")
def admin_logout():
    session.pop("is_admin", None)
    session.pop("admin_email", None)
    return redirect(url_for("admin_login"))


# ─────────────────────────────────────────────
# Entry Point
# ─────────────────────────────────────────────
if __name__ == "__main__":
    init_db()
    app.run(debug=False, port=5000)
