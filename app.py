"""
NeuroVault - Neural Security Authentication System
A futuristic secure login system with 2FA, animated UI, and cyberpunk aesthetics.
"""

import os
import io
import base64
import sqlite3
import secrets
from datetime import datetime, timezone
from functools import wraps

from flask import (
    Flask, render_template, request, redirect, url_for,
    flash, session, g, abort
)
from flask_login import (
    LoginManager, UserMixin, login_user, logout_user,
    login_required, current_user
)
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import generate_password_hash, check_password_hash
import pyotp
import qrcode


# =============================================================================
# App Configuration
# =============================================================================

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', secrets.token_hex(32))
app.config['DATABASE'] = os.path.join(app.root_path, 'database.db')
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

csrf = CSRFProtect(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message_category = 'info'


# =============================================================================
# Database Setup
# =============================================================================

def get_db():
    """Get database connection for current request."""
    if 'db' not in g:
        g.db = sqlite3.connect(app.config['DATABASE'])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA journal_mode=WAL")
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db


@app.teardown_appcontext
def close_db(exception):
    """Close database connection at end of request."""
    db = g.pop('db', None)
    if db is not None:
        db.close()


def init_db():
    """Initialize the database schema."""
    db = get_db()
    db.executescript('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            totp_secret TEXT,
            two_factor_enabled INTEGER DEFAULT 0,
            created_at TEXT DEFAULT (datetime('now')),
            last_login TEXT,
            login_count INTEGER DEFAULT 0,
            security_score INTEGER DEFAULT 40
        );

        CREATE TABLE IF NOT EXISTS login_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            login_time TEXT DEFAULT (datetime('now')),
            ip_address TEXT,
            user_agent TEXT,
            status TEXT DEFAULT 'success',
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS active_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            session_token TEXT NOT NULL,
            created_at TEXT DEFAULT (datetime('now')),
            ip_address TEXT,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );
    ''')
    db.commit()


with app.app_context():
    init_db()


# =============================================================================
# User Model
# =============================================================================

class User(UserMixin):
    """User model for Flask-Login integration."""

    def __init__(self, id, username, email, password_hash, totp_secret=None,
                 two_factor_enabled=False, created_at=None, last_login=None,
                 login_count=0, security_score=40):
        self.id = id
        self.username = username
        self.email = email
        self.password_hash = password_hash
        self.totp_secret = totp_secret
        self.two_factor_enabled = bool(two_factor_enabled)
        self.created_at = created_at
        self.last_login = last_login
        self.login_count = login_count
        self.security_score = security_score

    @staticmethod
    def get_by_id(user_id):
        db = get_db()
        row = db.execute('SELECT * FROM users WHERE id = ?', (user_id,)).fetchone()
        if row:
            return User(**dict(row))
        return None

    @staticmethod
    def get_by_username(username):
        db = get_db()
        row = db.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
        if row:
            return User(**dict(row))
        return None

    @staticmethod
    def get_by_email(email):
        db = get_db()
        row = db.execute('SELECT * FROM users WHERE email = ?', (email,)).fetchone()
        if row:
            return User(**dict(row))
        return None

    def calculate_security_score(self):
        """Calculate dynamic security score based on account settings."""
        score = 40  # Base score for having an account
        if self.two_factor_enabled:
            score += 35
        if self.login_count and self.login_count > 0:
            score += 15
        # Password strength is assumed good (enforced at registration)
        score += 10
        return min(score, 100)


@login_manager.user_loader
def load_user(user_id):
    return User.get_by_id(int(user_id))


# =============================================================================
# Rate Limiting (Simple in-memory)
# =============================================================================

_rate_limit_store = {}

def rate_limit(max_attempts=5, window=300):
    """Simple rate limiting decorator. Only counts POST requests."""
    def decorator(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            # Only rate-limit POST requests (actual login attempts)
            if request.method != 'POST':
                return f(*args, **kwargs)

            ip = request.remote_addr
            key = f"{f.__name__}:{ip}"
            now = datetime.now(timezone.utc).timestamp()

            if key in _rate_limit_store:
                attempts, first_attempt = _rate_limit_store[key]
                if now - first_attempt > window:
                    _rate_limit_store[key] = (1, now)
                elif attempts >= max_attempts:
                    flash('Too many attempts. Please wait before trying again.', 'error')
                    return render_template('login.html'), 429
                else:
                    _rate_limit_store[key] = (attempts + 1, first_attempt)
            else:
                _rate_limit_store[key] = (1, now)

            return f(*args, **kwargs)
        return wrapped
    return decorator


# =============================================================================
# Utility Functions
# =============================================================================

def generate_qr_code(uri):
    """Generate a QR code image as base64 string."""
    qr = qrcode.QRCode(version=1, box_size=10, border=4)
    qr.add_data(uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#00f0ff", back_color="#0a0a0f")
    buffer = io.BytesIO()
    img.save(buffer, format='PNG')
    buffer.seek(0)
    return base64.b64encode(buffer.getvalue()).decode('utf-8')


def log_login(user_id, status='success'):
    """Record a login attempt in history."""
    db = get_db()
    db.execute(
        'INSERT INTO login_history (user_id, ip_address, user_agent, status) VALUES (?, ?, ?, ?)',
        (user_id, request.remote_addr, request.user_agent.string[:200], status)
    )
    db.commit()


def validate_password_strength(password):
    """Validate password meets security requirements."""
    errors = []
    if len(password) < 8:
        errors.append('Password must be at least 8 characters long')
    if not any(c.isupper() for c in password):
        errors.append('Password must contain at least one uppercase letter')
    if not any(c.islower() for c in password):
        errors.append('Password must contain at least one lowercase letter')
    if not any(c.isdigit() for c in password):
        errors.append('Password must contain at least one number')
    if not any(c in '!@#$%^&*()_+-=[]{}|;:,.<>?' for c in password):
        errors.append('Password must contain at least one special character')
    return errors


# =============================================================================
# Routes
# =============================================================================

@app.route('/')
def index():
    """Landing page - redirect to dashboard if logged in."""
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))


@app.route('/register', methods=['GET', 'POST'])
def register():
    """User registration with password strength validation."""
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')

        # Validation
        errors = []
        if not username or len(username) < 3:
            errors.append('Username must be at least 3 characters')
        if not email or '@' not in email:
            errors.append('Please provide a valid email address')
        if password != confirm_password:
            errors.append('Passwords do not match')

        pwd_errors = validate_password_strength(password)
        errors.extend(pwd_errors)

        if User.get_by_username(username):
            errors.append('Username already exists')
        if User.get_by_email(email):
            errors.append('Email already registered')

        if errors:
            for error in errors:
                flash(error, 'error')
            return render_template('register.html', username=username, email=email)

        # Create user
        password_hash = generate_password_hash(password, method='pbkdf2:sha256:600000')
        db = get_db()
        db.execute(
            'INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)',
            (username, email, password_hash)
        )
        db.commit()

        flash('Account created successfully! Welcome to NeuroVault.', 'success')
        return redirect(url_for('login'))

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
@rate_limit(max_attempts=5, window=300)
def login():
    """User login with rate limiting."""
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        user = User.get_by_username(username)

        if user and check_password_hash(user.password_hash, password):
            if user.two_factor_enabled:
                # Store user ID in session for 2FA step
                session['2fa_user_id'] = user.id
                session['2fa_pending'] = True
                return redirect(url_for('two_factor_login'))

            # Direct login (no 2FA)
            login_user(user, remember=True)
            db = get_db()
            db.execute(
                'UPDATE users SET last_login = datetime("now"), login_count = login_count + 1 WHERE id = ?',
                (user.id,)
            )
            db.commit()
            log_login(user.id, 'success')
            flash('Neural link established. Welcome back!', 'success')
            return redirect(url_for('dashboard'))
        else:
            if user:
                log_login(user.id, 'failed')
            flash('Invalid credentials. Access denied.', 'error')

    return render_template('login.html')


@app.route('/two-factor', methods=['GET', 'POST'])
def two_factor_login():
    """Two-factor authentication verification."""
    if not session.get('2fa_pending'):
        return redirect(url_for('login'))

    user_id = session.get('2fa_user_id')
    if not user_id:
        return redirect(url_for('login'))

    if request.method == 'POST':
        token = request.form.get('token', '').strip()
        user = User.get_by_id(user_id)

        if user and user.totp_secret:
            totp = pyotp.TOTP(user.totp_secret)
            if totp.verify(token, valid_window=1):
                session.pop('2fa_user_id', None)
                session.pop('2fa_pending', None)
                login_user(user, remember=True)
                db = get_db()
                db.execute(
                    'UPDATE users SET last_login = datetime("now"), login_count = login_count + 1 WHERE id = ?',
                    (user.id,)
                )
                db.commit()
                log_login(user.id, 'success')
                flash('Two-factor verified. Neural link established!', 'success')
                return redirect(url_for('dashboard'))
            else:
                log_login(user.id, 'failed_2fa')
                flash('Invalid authentication code. Try again.', 'error')

    return render_template('two_factor_login.html')


@app.route('/dashboard')
@login_required
def dashboard():
    """User dashboard with security metrics."""
    db = get_db()

    # Refresh user data
    user = User.get_by_id(current_user.id)
    security_score = user.calculate_security_score()

    # Update security score in DB
    db.execute('UPDATE users SET security_score = ? WHERE id = ?', (security_score, user.id))
    db.commit()

    # Get login history
    history = db.execute(
        'SELECT * FROM login_history WHERE user_id = ? ORDER BY login_time DESC LIMIT 5',
        (user.id,)
    ).fetchall()

    return render_template('dashboard.html', user=user, security_score=security_score, history=history)


@app.route('/setup-2fa', methods=['GET', 'POST'])
@login_required
def setup_2fa():
    """Set up two-factor authentication."""
    user = User.get_by_id(current_user.id)

    if request.method == 'POST':
        token = request.form.get('token', '').strip()
        secret = session.get('temp_totp_secret')

        if secret and token:
            totp = pyotp.TOTP(secret)
            if totp.verify(token, valid_window=1):
                db = get_db()
                db.execute(
                    'UPDATE users SET totp_secret = ?, two_factor_enabled = 1 WHERE id = ?',
                    (secret, current_user.id)
                )
                db.commit()
                session.pop('temp_totp_secret', None)
                flash('Two-factor authentication activated! Your vault is now fortified.', 'success')
                return redirect(url_for('dashboard'))
            else:
                flash('Invalid code. Please try again.', 'error')

    # Generate new TOTP secret
    secret = pyotp.random_base32()
    session['temp_totp_secret'] = secret

    totp = pyotp.TOTP(secret)
    provisioning_uri = totp.provisioning_uri(
        name=user.email,
        issuer_name='NeuroVault Security'
    )
    qr_code = generate_qr_code(provisioning_uri)

    return render_template('setup_2fa.html', qr_code=qr_code, secret=secret, user=user)


@app.route('/disable-2fa', methods=['POST'])
@login_required
def disable_2fa():
    """Disable two-factor authentication."""
    db = get_db()
    db.execute(
        'UPDATE users SET totp_secret = NULL, two_factor_enabled = 0 WHERE id = ?',
        (current_user.id,)
    )
    db.commit()
    flash('Two-factor authentication disabled.', 'warning')
    return redirect(url_for('dashboard'))


@app.route('/logout')
@login_required
def logout():
    """Log out the current user."""
    # Clear custom session data
    session.pop('2fa_user_id', None)
    session.pop('2fa_pending', None)
    session.pop('temp_totp_secret', None)
    logout_user()
    flash('Neural link severed. You have been logged out.', 'info')
    response = redirect(url_for('login'))
    # Explicitly delete the remember-me cookie on the response
    # to guarantee the browser won't re-authenticate on redirect.
    response.delete_cookie(
        'remember_token',
        path='/',
    )
    return response


# =============================================================================
# Error Handlers
# =============================================================================

@app.errorhandler(404)
def not_found(e):
    return render_template('base.html', error_code=404, error_message='Neural pathway not found'), 404


@app.errorhandler(500)
def server_error(e):
    return render_template('base.html', error_code=500, error_message='System malfunction detected'), 500


# =============================================================================
# Run
# =============================================================================

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    debug = os.environ.get('FLASK_ENV') != 'production'
    app.run(debug=debug, host='0.0.0.0', port=port)