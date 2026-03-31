"""
Secure AI-Based Voting System
================================
Backend: Python Flask
Face Recognition: OpenCV + face_recognition
Fingerprint: Hardware (pyserial) with Start Button
Database: SQLite (local) + Firebase Realtime DB (votes)
Auth: bcrypt password hashing + session management
"""

import os
import base64
import sqlite3
import numpy as np
import requests
from datetime import datetime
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
app.secret_key = "SECURE_VOTING_SECRET_KEY_2024"

DATABASE      = "database.db"
FACE_DATA_DIR = "face_data"
ADMIN_EMAIL   = "admin@vote.com"
ADMIN_PASSWORD = "Admin@1234"

# Change to your actual COM port
SERIAL_PORT = "COM4"
BAUD_RATE   = 9600

os.makedirs(FACE_DATA_DIR, exist_ok=True)

# ─────────────────────────────────────────────
# Firebase Configuration
# ─────────────────────────────────────────────
FIREBASE_URL = "https://user21-a1e44-default-rtdb.firebaseio.com"

def firebase_put(path, data):
    """SET data at a specific Firebase path."""
    try:
        res = requests.put(f"{FIREBASE_URL}/{path}.json", json=data, timeout=5)
        return res.json()
    except Exception as e:
        print(f"[FIREBASE] put error: {e}")
        return None

def firebase_get(path):
    """GET data from Firebase path."""
    try:
        res = requests.get(f"{FIREBASE_URL}/{path}.json", timeout=5)
        return res.json()
    except Exception as e:
        print(f"[FIREBASE] get error: {e}")
        return None

# ─────────────────────────────────────────────
# Political Parties
# ─────────────────────────────────────────────
PARTIES = [
    {"id": 1, "name": "TVK",      "symbol": "📯", "color": "#FF6B00"},
    {"id": 2, "name": "DMK",      "symbol": "☀️", "color": "#E32636"},
    {"id": 3, "name": "ADMK",     "symbol": "🌿", "color": "#006400"},
    {"id": 4, "name": "NTK",      "symbol": "🌾", "color": "#FF0000"},
    {"id": 5, "name": "Congress", "symbol": "✋", "color": "#138808"},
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

    # Init Firebase vote counters if empty
    existing = firebase_get("votes")
    if not existing:
        firebase_put("votes", {p["name"]: 0 for p in PARTIES})
        firebase_put("total", {"registered": 0, "voted": 0})
        print("[FIREBASE] Initialised vote counters.")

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
def save_face_image(base64_img, user_email):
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
        print(f"[FACE] save error: {e}")
        return None

def verify_face(base64_img, stored_path):
    try:
        header, data = base64_img.split(",", 1)
        img_bytes = base64.b64decode(data)
        nparr = np.frombuffer(img_bytes, np.uint8)
        live_img = cv2.imdecode(nparr, cv2.IMREAD_COLOR)
        live_rgb = cv2.cvtColor(live_img, cv2.COLOR_BGR2RGB)
        stored_img = face_recognition.load_image_file(stored_path)
        live_enc   = face_recognition.face_encodings(live_rgb)
        stored_enc = face_recognition.face_encodings(stored_img)
        if not live_enc or not stored_enc:
            return False
        return face_recognition.compare_faces([stored_enc[0]], live_enc[0], tolerance=0.55)[0]
    except Exception as e:
        print(f"[FACE] verify error: {e}")
        return False

# ─────────────────────────────────────────────
# Fingerprint Hardware Helper
# ─────────────────────────────────────────────
def get_fingerprint_from_hardware():
    try:
        ser = serial.Serial(SERIAL_PORT, BAUD_RATE, timeout=10)
        print("[FP] Waiting for fingerprint from hardware...")
        fingerprint_id = ser.readline().decode().strip()
        ser.close()
        if not fingerprint_id:
            return None
        print(f"[FP] Received: {fingerprint_id}")
        return fingerprint_id
    except serial.SerialException as e:
        print(f"[FP] Serial error: {e}")
        return None
    except Exception as e:
        print(f"[FP] Error: {e}")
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
    data           = request.get_json(force=True)
    name           = data.get("name", "").strip()
    email          = data.get("email", "").strip().lower()
    password       = data.get("password", "")
    fingerprint_id = data.get("fingerprint_id", "").strip()
    face_image     = data.get("face_image", "")

    if not all([name, email, password, fingerprint_id, face_image]):
        return jsonify({"success": False, "message": "All fields are required."}), 400

    with get_db() as conn:
        existing = conn.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone()
        if existing:
            return jsonify({"success": False, "message": "Email already registered."}), 400

    face_path = save_face_image(face_image, email)
    if not face_path:
        return jsonify({"success": False, "message": "Could not process face image."}), 400

    stored_img = face_recognition.load_image_file(face_path)
    if not face_recognition.face_encodings(stored_img):
        os.remove(face_path)
        return jsonify({"success": False, "message": "No face detected. Please retake the photo."}), 400

    pw_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()

    with get_db() as conn:
        conn.execute(
            "INSERT INTO users (name, email, password_hash, fingerprint_id, face_image_path) VALUES (?,?,?,?,?)",
            (name, email, pw_hash, fingerprint_id, face_path)
        )
        conn.commit()

    # Firebase: increment registered count
    total = firebase_get("total") or {"registered": 0, "voted": 0}
    total["registered"] = int(total.get("registered", 0)) + 1
    firebase_put("total", total)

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
    data       = request.get_json(force=True)
    email      = data.get("email", "").strip().lower()
    face_image = data.get("face_image", "")

    if not email or not face_image:
        return jsonify({"success": False, "message": "Email and face image required."}), 400

    with get_db() as conn:
        user = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()

    if not user:
        return jsonify({"success": False, "message": "User not found."}), 404

    face_match = verify_face(face_image, user["face_image_path"])
    if not face_match:
        return jsonify({"success": False, "message": "Face not matched. Please try again."}), 401

    session["user_id"]              = user["id"]
    session["user_name"]            = user["name"]
    session["user_email"]           = user["email"]
    session["has_voted"]            = bool(user["has_voted"])
    session["fingerprint_verified"] = False

    return jsonify({"success": True, "message": "Face verified! Proceed to fingerprint."})

# ─────────────────────────────────────────────
# Routes – Fingerprint Verification
# ─────────────────────────────────────────────
@app.route("/fingerprint", methods=["GET"])
@login_required
def fingerprint_page():
    if session.get("fingerprint_verified"):
        return redirect(url_for("vote"))
    return render_template("fingerprint.html", user_name=session.get("user_name"))

@app.route("/api/fingerprint", methods=["POST"])
@login_required
def api_fingerprint():
    fingerprint_id = get_fingerprint_from_hardware()

    if not fingerprint_id:
        return jsonify({
            "success": False,
            "message": "No fingerprint data received. Please place your finger and try again."
        }), 500

    with get_db() as conn:
        user = conn.execute(
            "SELECT fingerprint_id FROM users WHERE id=?",
            (session["user_id"],)
        ).fetchone()

    if fingerprint_id != user["fingerprint_id"]:
        return jsonify({
            "success": False,
            "message": "Fingerprint mismatch! Authentication failed."
        }), 401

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

        conn.execute(
            "INSERT INTO votes (user_id, party_id) VALUES (?,?)",
            (session["user_id"], party_id)
        )
        conn.execute(
            "UPDATE users SET has_voted=1, voted_party=? WHERE id=?",
            (party_id, session["user_id"])
        )
        conn.commit()

    party_name = next(p["name"] for p in PARTIES if p["id"] == party_id)

    # Firebase: increment party vote count
    votes_data = firebase_get("votes") or {p["name"]: 0 for p in PARTIES}
    votes_data[party_name] = int(votes_data.get(party_name, 0)) + 1
    firebase_put("votes", votes_data)

    # Firebase: increment total voted
    total = firebase_get("total") or {"registered": 0, "voted": 0}
    total["voted"] = int(total.get("voted", 0)) + 1
    firebase_put("total", total)

    # Firebase: log individual vote
    safe_email = session.get("user_email", "").replace("@", "_").replace(".", "_")
    firebase_put(f"vote_log/{safe_email}", {
        "user_name" : session.get("user_name"),
        "user_email": session.get("user_email"),
        "party"     : party_name,
        "voted_at"  : datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    })

    session["has_voted"] = True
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
    # Pull ALL data from Firebase
    votes_data = firebase_get("votes") or {}
    total_data = firebase_get("total") or {"registered": 0, "voted": 0}
    vote_log   = firebase_get("vote_log") or {}

    total_users = int(total_data.get("registered", 0))
    total_votes = int(total_data.get("voted", 0))

    party_results = [
        {**p, "votes": int(votes_data.get(p["name"], 0))}
        for p in PARTIES
    ]

    # Recent voters list (latest 10)
    recent_voters = sorted(
        vote_log.values(),
        key=lambda x: x.get("voted_at", ""),
        reverse=True
    )[:10]

    return render_template(
        "admin.html",
        total_users=total_users,
        total_votes=total_votes,
        parties=party_results,
        recent_voters=recent_voters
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
