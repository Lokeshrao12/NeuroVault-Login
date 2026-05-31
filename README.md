# 🛡️ NeuroVault — Neural Security Authentication System

A cyberpunk-themed, futuristic secure login system built with Flask. Features two-factor authentication, animated UI with glassmorphism effects, real-time password strength analysis, and a stunning security dashboard.

![Python](https://img.shields.io/badge/Python-3.9+-00f0ff?style=flat-square&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.x-7b2ff7?style=flat-square&logo=flask&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-00ff88?style=flat-square)

---

## ✨ Features

### 🔐 Security
- **PBKDF2-SHA256** password hashing (600,000 iterations)
- **TOTP Two-Factor Authentication** with QR code provisioning
- **CSRF Protection** on all forms via Flask-WTF
- **Rate Limiting** on login attempts (5 per 5 minutes)
- **HTTP-Only Session Cookies** with SameSite protection
- **Password Strength Validation** with 5 criteria enforcement
- **Login History Tracking** with IP and User-Agent logging

### 🎨 Design
- **Cyberpunk Aesthetic** with neural network-inspired animations
- **Glassmorphism** cards with frosted-glass backdrop blur
- **Animated Particle Background** with floating neon dots
- **Holographic Sweep Effects** on authentication cards
- **Pulsing Neon Borders** and focus glow effects
- **Real-time Password Strength Meter** with visual indicators
- **Animated Security Score Circle** on dashboard
- **Terminal-style Typography** with Orbitron + Share Tech Mono fonts
- **Scan-line CRT Overlay** for retro-futuristic ambiance
- **Micro-animations** on every interaction (hover, focus, submit)

### 📊 Dashboard
- **Dynamic Security Score** (0-100) based on account configuration
- **Circular Progress Visualization** with gradient fills
- **2FA Status Indicator** with pulsing dot animation
- **Login History Timeline** with color-coded entries
- **Account Details Panel** with encryption info

---

## 🚀 Quick Start

### Prerequisites
- Python 3.9 or higher
- pip (Python package manager)

### Installation

```bash
# 1. Navigate to the project directory
cd secure-login-system

# 2. Create a virtual environment
python -m venv venv

# 3. Activate it
# Windows:
venv\Scripts\activate
# macOS/Linux:
source venv/bin/activate

# 4. Install dependencies
pip install -r requirements.txt

# 5. Run the application
python app.py
```

### Access
Open your browser and navigate to: **http://localhost:5000**

---

## 📁 Project Structure

```
secure-login-system/
├── app.py                  # Flask application (routes, models, auth logic)
├── database.db             # SQLite database (auto-created on first run)
├── requirements.txt        # Python dependencies
├── README.md               # This file
├── static/
│   └── style.css           # Cyberpunk CSS design system (~900 lines)
└── templates/
    ├── base.html            # Base template with animated background
    ├── login.html           # Login page with glowing inputs
    ├── register.html        # Registration with password strength meter
    ├── dashboard.html       # Security dashboard with metrics
    ├── two_factor_login.html # 2FA code verification with digit display
    └── setup_2fa.html       # 2FA setup with QR code
```

---

## 🔧 Configuration

Key settings in `app.py`:

| Setting | Default | Description |
|---------|---------|-------------|
| `SECRET_KEY` | Random 64-char hex | Session encryption key |
| `DATABASE` | `database.db` | SQLite database path |
| `SESSION_COOKIE_HTTPONLY` | `True` | Prevent JS access to cookies |
| `SESSION_COOKIE_SAMESITE` | `Lax` | CSRF cookie protection |

---

## 🛡️ Security Score Breakdown

| Factor | Points | Description |
|--------|--------|-------------|
| Account exists | +40 | Base score for registration |
| 2FA enabled | +35 | Two-factor authentication active |
| Login history | +15 | At least one successful login |
| Password strength | +10 | Strong password (enforced) |
| **Maximum** | **100** | All security measures active |

---

## 📝 License

MIT License — feel free to use and modify.

---

<p align="center">
  <strong>Built with 🧠 by NeuroVault</strong><br>
  <em>Your neural security, our priority.</em>
</p>
