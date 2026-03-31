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

# 🔥 Firebase
import firebase_admin
from firebase_admin import credentials, db

# ─────────────────────────────────────────────
# App Config
# ─────────────────────────────────────────────
app = Flask(__name__)
app.secret_key = "CHANGE_THIS_SECRET"

DATABASE = "database.db"
FACE_DATA_DIR = "face_data"

SERIAL_PORT = "COM5"
BAUD_RATE = 9600

# Firebase Config
FIREBASE_CRED_PATH = "aaa.json"
FIREBASE_DB_URL = "https://user21-a1e44-default-rtdb.firebaseio.com/"

cred = credentials.Certificate(FIREBASE_CRED_PATH)
firebase_admin.initialize_app(cred, {
    "databaseURL": FIREBASE_DB_URL
})

os.makedirs(FACE_DATA_DIR, exist_ok=True)

# ─────────────────────────────────────────────
# Parties
# ─────────────────────────────────────────────
PARTIES = [
    {"id": 1, "name": "Progressive Alliance"},
    {"id": 2, "name": "Green Future Party"},
    {"id": 3, "name": "United Democratic Front"},
    {"id": 4, "name": "People's Republic Party"},
    {"id": 5, "name": "National Reform Union"},
]

# ─────────────────────────────────────────────
# DB
# ─────────────────────────────────────────────
def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT,
            email TEXT UNIQUE,
            password_hash TEXT,
            fingerprint_id TEXT,
            face_image_path TEXT,
            has_voted INTEGER DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS votes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            party_id INTEGER
        );
        """)

# ─────────────────────────────────────────────
# Firebase Helpers
# ─────────────────────────────────────────────
def firebase_add_user(data):
    try:
        db.reference("users").push(data)
    except Exception as e:
        print("Firebase user error:", e)


def firebase_add_vote(data):
    try:
        db.reference("votes").push(data)
    except Exception as e:
        print("Firebase vote error:", e)


def update_party_count(party_id):
    try:
        ref = db.reference(f"results/{party_id}")
        current = ref.get() or 0
        ref.set(current + 1)
    except Exception as e:
        print("Firebase count error:", e)

# ─────────────────────────────────────────────
# Auth
# ─────────────────────────────────────────────
def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect("/login")
        return f(*args, **kwargs)
    return wrapper

# ─────────────────────────────────────────────
# Face
# ─────────────────────────────────────────────
def save_face_image(base64_img, email):
    header, data = base64_img.split(",", 1)
    img_bytes = base64.b64decode(data)
    nparr = np.frombuffer(img_bytes, np.uint8)
    img = cv2.imdecode(nparr, cv2.IMREAD_COLOR)

    path = os.path.join(FACE_DATA_DIR, email.replace("@", "_") + ".jpg")
    cv2.imwrite(path, img)
    return path


def verify_face(base64_img, stored_path):
    header, data = base64_img.split(",", 1)
    img_bytes = base64.b64decode(data)
    nparr = np.frombuffer(img_bytes, np.uint8)
    live_img = cv2.imdecode(nparr, cv2.IMREAD_COLOR)

    live_enc = face_recognition.face_encodings(live_img)
    stored = face_recognition.load_image_file(stored_path)
    stored_enc = face_recognition.face_encodings(stored)

    if not live_enc or not stored_enc:
        return False

    return face_recognition.compare_faces([stored_enc[0]], live_enc[0])[0]

# ─────────────────────────────────────────────
# Fingerprint
# ─────────────────────────────────────────────
def get_fingerprint():
    try:
        ser = serial.Serial(SERIAL_PORT, BAUD_RATE, timeout=10)
        fid = ser.readline().decode().strip()
        ser.close()
        return fid
    except:
        return None

# ─────────────────────────────────────────────
# Routes
# ─────────────────────────────────────────────
@app.route("/")
def home():
    return redirect("/login")


@app.route("/login")
def login_page():
    return render_template("login.html")
@app.route("/register")
def register_page():
    return render_template("register.html")
# REGISTER
@app.route("/api/register", methods=["POST"])
def register():
    data = request.get_json()

    name = data["name"]
    email = data["email"]
    password = data["password"]
    fingerprint_id = data["fingerprint_id"]
    face_image = data["face_image"]

    face_path = save_face_image(face_image, email)

    pw_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()

    with get_db() as conn:
        conn.execute(
            "INSERT INTO users (name,email,password_hash,fingerprint_id,face_image_path) VALUES (?,?,?,?,?)",
            (name, email, pw_hash, fingerprint_id, face_path)
        )
        conn.commit()

    # 🔥 Firebase
    firebase_add_user({
        "name": name,
        "email": email,
        "fingerprint_id": fingerprint_id,
        "face": face_path,
        "has_voted": False
    })

    return jsonify({"msg": "Registered"})

# LOGIN (face only)
@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json()
    email = data["email"]
    face = data["face_image"]

    with get_db() as conn:
        user = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()

    if not user:
        return jsonify({"error": "User not found"}), 404

    if not verify_face(face, user["face_image_path"]):
        return jsonify({"error": "Face mismatch"}), 401

    session["user_id"] = user["id"]
    session["email"] = email
    return jsonify({"msg": "Face verified"})

# FINGERPRINT
@app.route("/api/fingerprint", methods=["POST"])
@login_required
def fingerprint():
    fid = get_fingerprint()

    with get_db() as conn:
        user = conn.execute(
            "SELECT fingerprint_id FROM users WHERE id=?",
            (session["user_id"],)
        ).fetchone()

    if fid != user["fingerprint_id"]:
        return jsonify({"error": "Fingerprint mismatch"}), 401

    session["verified"] = True
    return jsonify({"msg": "Fingerprint verified"})

# VOTE
@app.route("/api/vote", methods=["POST"])
@login_required
def vote():
    if not session.get("verified"):
        return jsonify({"error": "Not verified"}), 403

    party_id = request.json["party_id"]

    with get_db() as conn:
        conn.execute(
            "INSERT INTO votes (user_id, party_id) VALUES (?,?)",
            (session["user_id"], party_id)
        )
        conn.commit()

    party_name = next(p["name"] for p in PARTIES if p["id"] == party_id)

    # 🔥 Firebase vote
    firebase_add_vote({
        "user": session["email"],
        "party_id": party_id,
        "party": party_name
    })

    update_party_count(party_id)

    return jsonify({"msg": f"Voted for {party_name}"})

# ─────────────────────────────────────────────
# Run
# ─────────────────────────────────────────────
if __name__ == "__main__":
    init_db()
    app.run(debug=True)