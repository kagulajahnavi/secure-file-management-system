import bcrypt
import pyotp
import sqlite3
import os

class AuthSystem:
    def __init__(self, db_path="users.db"):
        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    two_fa_secret TEXT,
                    is_two_fa_enabled INTEGER DEFAULT 0
                )
            """)
            conn.commit()

    def register(self, username, password):
        salt = bcrypt.gensalt()
        password_hash = bcrypt.hashpw(password.encode(), salt)
        
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute(
                    "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                    (username, password_hash.decode())
                )
                conn.commit()
            return True, "User registered successfully."
        except sqlite3.IntegrityError:
            return False, "Username already exists."

    def login(self, username, password):
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT password_hash, two_fa_secret, is_two_fa_enabled FROM users WHERE username = ?", (username,))
            user = cursor.fetchone()
            
            if user and bcrypt.checkpw(password.encode(), user[0].encode()):
                return True, {"username": username, "two_fa_enabled": bool(user[2]), "secret": user[1]}
            return False, "Invalid username or password."

    def enable_2fa(self, username):
        secret = pyotp.random_base32()
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute(
                "UPDATE users SET two_fa_secret = ?, is_two_fa_enabled = 1 WHERE username = ?",
                (secret, username)
            )
            conn.commit()
        
        # In a real app, you'd show a QR code. Here we provide the provisioning URI.
        totp = pyotp.TOTP(secret)
        provisioning_uri = totp.provisioning_uri(name=username, issuer_name="SecureFileSystem")
        return secret, provisioning_uri

    def verify_2fa(self, secret, code):
        totp = pyotp.TOTP(secret)
        return totp.verify(code)
