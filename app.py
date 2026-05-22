from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import bcrypt
import pyotp
import qrcode
import io
import base64
import os
import re
from datetime import timedelta
from markupsafe import escape

app = Flask(__name__)

# ── Security Config ──────────────────────────────────────────────────────────
app.secret_key = os.urandom(32)
app.permanent_session_lifetime = timedelta(minutes=30)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///users.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

db = SQLAlchemy(app)

# Rate limiting — brute-force protection
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"]
)

# ── Models ───────────────────────────────────────────────────────────────────
class User(db.Model):
    id            = db.Column(db.Integer, primary_key=True)
    username      = db.Column(db.String(80),  unique=True, nullable=False)
    email         = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(200), nullable=False)
    totp_secret   = db.Column(db.String(32),  nullable=True)
    two_fa_enabled= db.Column(db.Boolean, default=False)

# ── Validators ───────────────────────────────────────────────────────────────
def validate_username(username):
    return bool(re.match(r'^[a-zA-Z0-9_]{3,20}$', username))

def validate_email(email):
    return bool(re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', email))

def validate_password(password):
    """Min 8 chars, 1 upper, 1 lower, 1 digit, 1 special."""
    if len(password) < 8:
        return False, "Password must be at least 8 characters."
    if not re.search(r'[A-Z]', password):
        return False, "Password must contain an uppercase letter."
    if not re.search(r'[a-z]', password):
        return False, "Password must contain a lowercase letter."
    if not re.search(r'\d', password):
        return False, "Password must contain a digit."
    if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
        return False, "Password must contain a special character."
    return True, ""

# ── Routes ───────────────────────────────────────────────────────────────────
@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))


@app.route('/register', methods=['GET', 'POST'])
@limiter.limit("10 per minute")
def register():
    if request.method == 'POST':
        username = escape(request.form.get('username', '').strip())
        email    = escape(request.form.get('email', '').strip())
        password = request.form.get('password', '')
        confirm  = request.form.get('confirm_password', '')

        if not validate_username(username):
            flash('Username must be 3-20 chars, letters/numbers/underscore only.', 'error')
            return render_template('register.html')
        if not validate_email(email):
            flash('Invalid email address.', 'error')
            return render_template('register.html')

        ok, msg = validate_password(password)
        if not ok:
            flash(msg, 'error')
            return render_template('register.html')
        if password != confirm:
            flash('Passwords do not match.', 'error')
            return render_template('register.html')

        if User.query.filter_by(username=username).first():
            flash('Username already taken.', 'error')
            return render_template('register.html')
        if User.query.filter_by(email=email).first():
            flash('Email already registered.', 'error')
            return render_template('register.html')

        hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12))
        user = User(username=username, email=email, password_hash=hashed.decode())
        db.session.add(user)
        db.session.commit()

        flash('Account created! Please log in.', 'success')
        return redirect(url_for('login'))

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("10 per minute")
def login():
    if request.method == 'POST':
        username = escape(request.form.get('username', '').strip())
        password = request.form.get('password', '')

        user = User.query.filter_by(username=username).first()

        if not user or not bcrypt.checkpw(password.encode(), user.password_hash.encode()):
            flash('Invalid username or password.', 'error')
            return render_template('login.html')

        if user.two_fa_enabled:
            session['pre_2fa_user_id'] = user.id
            return redirect(url_for('verify_2fa'))

        session.permanent = True
        session['user_id']  = user.id
        session['username'] = user.username
        flash(f'Welcome back, {user.username}!', 'success')
        return redirect(url_for('dashboard'))

    return render_template('login.html')


@app.route('/verify-2fa', methods=['GET', 'POST'])
def verify_2fa():
    if 'pre_2fa_user_id' not in session:
        return redirect(url_for('login'))

    if request.method == 'POST':
        token = request.form.get('token', '').strip()
        user  = User.query.get(session['pre_2fa_user_id'])

        totp = pyotp.TOTP(user.totp_secret)
        if totp.verify(token):
            session.pop('pre_2fa_user_id', None)
            session.permanent = True
            session['user_id']  = user.id
            session['username'] = user.username
            flash(f'Welcome back, {user.username}!', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid 2FA code. Try again.', 'error')

    return render_template('verify_2fa.html')


@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        flash('Please log in to access the dashboard.', 'error')
        return redirect(url_for('login'))
    user = User.query.get(session['user_id'])
    return render_template('dashboard.html', user=user)


@app.route('/setup-2fa', methods=['GET', 'POST'])
def setup_2fa():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    user = User.query.get(session['user_id'])

    if request.method == 'POST':
        token  = request.form.get('token', '').strip()
        secret = session.get('temp_totp_secret')
        if not secret:
            flash('Session expired. Try again.', 'error')
            return redirect(url_for('setup_2fa'))

        totp = pyotp.TOTP(secret)
        if totp.verify(token):
            user.totp_secret    = secret
            user.two_fa_enabled = True
            db.session.commit()
            session.pop('temp_totp_secret', None)
            flash('2FA enabled successfully!', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid code. Please scan again and retry.', 'error')

    # Generate a new TOTP secret and QR code
    secret = pyotp.random_base32()
    session['temp_totp_secret'] = secret
    totp   = pyotp.TOTP(secret)
    uri    = totp.provisioning_uri(name=user.email, issuer_name="SecureApp")

    img = qrcode.make(uri)
    buf = io.BytesIO()
    img.save(buf, format='PNG')
    qr_b64 = base64.b64encode(buf.getvalue()).decode()

    return render_template('setup_2fa.html', qr_code=qr_b64, secret=secret)


@app.route('/disable-2fa', methods=['POST'])
def disable_2fa():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    user = User.query.get(session['user_id'])
    user.two_fa_enabled = False
    user.totp_secret    = None
    db.session.commit()
    flash('2FA disabled.', 'success')
    return redirect(url_for('dashboard'))


@app.route('/logout')
def logout():
    session.clear()
    flash('You have been logged out.', 'success')
    return redirect(url_for('login'))


# ── Error handlers ───────────────────────────────────────────────────────────
@app.errorhandler(429)
def ratelimit_handler(e):
    flash('Too many attempts. Please wait and try again.', 'error')
    return render_template('login.html'), 429


if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True, port=5000)
