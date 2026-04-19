# 🔒 SecureFS — Secure File Management System

A Python-based secure file management system with **encryption**, **two-factor authentication**, **access control**, and **threat detection** — built with a premium web interface.

---

## ✨ Features

| Feature | Technology |
|---|---|
| **Password Authentication** | `bcrypt` (salted hashing) |
| **Two-Factor Auth (2FA)** | `pyotp` (TOTP, Google Authenticator) |
| **File Encryption** | `cryptography` (Fernet / AES) |
| **Access Control** | SQLite permissions table |
| **Malware Scanning** | Signature-based detection |
| **Buffer Overflow Protection** | Input length validation |
| **Web Interface** | FastAPI + HTML/CSS/JS |

---

## 📁 Project Structure

```
securefilesystem/
├── backend.py          # FastAPI web server (entry point)
├── auth.py             # User registration, login, 2FA
├── encryption.py       # Fernet AES file encryption/decryption
├── file_manager.py     # File operations, metadata, permissions
├── security.py         # Malware scanner, input validation
├── main.py             # CLI interface (alternative)
├── requirements.txt    # Python dependencies
├── static/
│   ├── index.html      # Web UI
│   ├── style.css       # Premium dark theme
│   └── app.js          # Frontend logic
├── vault/              # Encrypted file storage (auto-created)
├── users.db            # User database (auto-created)
└── metadata.db         # File metadata (auto-created)
```

---

## 🚀 Quick Setup

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Run the Web Application
```bash
python backend.py
```

### 3. Open in Browser
```
http://127.0.0.1:8000
```

### 4. (Optional) Run CLI Version
```bash
python main.py
```

---

## 🧪 How to Test

1. **Register** a new user on the web interface
2. **Login** with your credentials
3. **Upload** a file — it will be scanned for threats and encrypted
4. **Download** — the file is decrypted automatically
5. **Share** — grant read access to another registered user
6. **Enable 2FA** — get a TOTP secret for Google Authenticator

---

## 🔐 Security Architecture

```
User Request
    │
    ├── Input Validation (buffer overflow protection)
    │
    ├── Authentication
    │   ├── bcrypt password verification
    │   └── TOTP 2FA verification (if enabled)
    │
    ├── Threat Scanner
    │   ├── Malware signature matching
    │   └── File size limit enforcement
    │
    ├── Encryption Engine
    │   └── Fernet (AES) encrypt/decrypt
    │
    └── Access Control
        └── SQLite permission checks (owner/read/write)
```

---

## 👨‍💻 Authors

Built as an OS Security Project.
