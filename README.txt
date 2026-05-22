# 🔐 SecureApp – Secure Login System

A full-stack Flask web app with bcrypt password hashing, session management,
input validation, SQL injection protection, rate limiting, and optional TOTP 2FA.

---

## 📁 Project Structure

secure_login/
├── app.py               ← Main Flask application
├── requirements.txt     ← Python dependencies
└── templates/
    ├── base.html        ← Shared layout + styles
    ├── login.html
    ├── register.html
    ├── dashboard.html
    ├── verify_2fa.html
    └── setup_2fa.html

---

## ⚙️ Requirements

- Python 3.9 or newer  (https://www.python.org/downloads/)
- pip  (comes with Python)
- Visual Studio Code   (https://code.visualstudio.com/)
- VS Code Extension: Python (by Microsoft)

---

## 🚀 Setup Steps (run these in VS Code Terminal)

### Step 1 – Open the project folder in VS Code
  File → Open Folder → select the `secure_login` folder

### Step 2 – Open the integrated terminal
  View → Terminal   (or press  Ctrl + ` )

### Step 3 – Create a virtual environment
  python -m venv venv

### Step 4 – Activate the virtual environment

  Windows:
    venv\Scripts\activate

  Mac / Linux:
    source venv/bin/activate

  You should see (venv) at the start of the terminal prompt.

### Step 5 – Install dependencies
  pip install -r requirements.txt

### Step 6 – Run the app
  python app.py

### Step 7 – Open in browser
  http://127.0.0.1:5000

---

## 🔒 Security Features

| Feature               | How it works                                              |
|-----------------------|-----------------------------------------------------------|
| Password hashing      | bcrypt with cost factor 12 — slow & salted               |
| SQL injection         | SQLAlchemy ORM — parameterised queries only              |
| Input validation      | Regex checks on username, email, and password strength   |
| XSS protection        | Jinja2 auto-escaping + markupsafe escape()               |
| Session security      | HTTPOnly cookies, SameSite=Lax, 30-min expiry            |
| Brute-force guard     | Flask-Limiter: 10 login attempts per minute per IP       |
| Two-Factor Auth (2FA) | TOTP via pyotp — works with Google Authenticator / Authy |

---

## 📱 Using 2FA (optional)

1. Register and log in.
2. On the dashboard click "Enable Two-Factor Auth".
3. Scan the QR code with Google Authenticator or Authy.
4. Enter the 6-digit code to confirm activation.
5. Every future login will require the code.

---

## 🛑 Troubleshooting

| Problem                          | Fix                                             |
|----------------------------------|-------------------------------------------------|
| `ModuleNotFoundError`            | Make sure venv is active, rerun pip install     |
| Port 5000 already in use         | Change `port=5000` to `port=5001` in app.py     |
| `users.db` not created           | It auto-creates on first run inside secure_login|
| 429 Too Many Requests            | Wait 1 minute (rate limit reset)                |

---

## ⚠️ Production Notes

This app uses `debug=True` and `os.urandom` for the secret key.
Before deploying to a real server:
  - Set DEBUG=False
  - Use a fixed SECRET_KEY stored in an environment variable
  - Switch to PostgreSQL or MySQL
  - Serve behind HTTPS (TLS)
