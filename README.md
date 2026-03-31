# SecureVote – AI Based Voting System

## 📁 Folder Structure
```
voting_system/
├── app.py
├── database.db          (auto-created on first run)
├── face_data/           (auto-created – stores face images)
├── templates/
│   ├── register.html
│   ├── login.html
│   ├── fingerprint.html
│   ├── vote.html
│   ├── admin_login.html
│   └── admin.html
└── requirements.txt
```

## 📦 Install Dependencies
```bash
pip install flask opencv-python face_recognition bcrypt pyserial numpy
```

## ⚙️ Configuration (app.py)
Change this line to match your COM port:
```python
SERIAL_PORT = "COM10"     # Windows
# SERIAL_PORT = "/dev/ttyUSB0"  # Linux/Mac
BAUD_RATE = 9600
```

## ▶️ Run the Project
```bash
python app.py
```
Open browser: http://localhost:5000

## 🔐 Login Flow
1. Enter Email + Capture Face → Face Recognition check
2. Redirected to Fingerprint page → Click "Start Scan"
3. Hardware sends fingerprint ID via serial → Match check
4. ✅ Both pass → Vote page

## 👤 Admin Login
- URL: http://localhost:5000/admin/login
- Email: admin@vote.com
- Password: Admin@1234

## 🗃️ Database Schema
```sql
users (id, name, email, password_hash, fingerprint_id, face_image_path, has_voted, voted_party, created_at)
votes (id, user_id, party_id, voted_at)
```
