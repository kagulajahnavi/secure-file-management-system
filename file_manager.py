import sqlite3
import os
import shutil
from encryption import EncryptionEngine

class FileManager:
    def __init__(self, storage_dir="vault", db_path="metadata.db"):
        self.storage_dir = storage_dir
        self.db_path = db_path
        self.encryption = EncryptionEngine()
        
        if not os.path.exists(self.storage_dir):
            os.makedirs(self.storage_dir)
            
        self._init_db()

    def _init_db(self):
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS files (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    filename TEXT NOT NULL,
                    owner_username TEXT NOT NULL,
                    encrypted_filename TEXT NOT NULL,
                    size INTEGER,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS permissions (
                    file_id INTEGER,
                    username TEXT,
                    permission_type TEXT, -- 'read', 'write'
                    UNIQUE(file_id, username, permission_type),
                    FOREIGN KEY(file_id) REFERENCES files(id)
                )
            """)
            conn.commit()

    def upload_file(self, source_path, owner_username):
        filename = os.path.basename(source_path)
        encrypted_filename = f"file_{os.urandom(8).hex()}"
        dest_path = os.path.join(self.storage_dir, encrypted_filename)
        
        # Encrypt and store
        self.encryption.encrypt_file(source_path, dest_path)
        
        # Update metadata
        size = os.path.getsize(source_path)
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO files (filename, owner_username, encrypted_filename, size) VALUES (?, ?, ?, ?)",
                (filename, owner_username, encrypted_filename, size)
            )
            file_id = cursor.lastrowid
            # Owner has all permissions
            cursor.execute("INSERT INTO permissions (file_id, username, permission_type) VALUES (?, ?, ?)", (file_id, owner_username, 'owner'))
            conn.commit()
        return True, "File uploaded and encrypted successfully."

    def list_files(self, username):
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT f.id, f.filename, f.owner_username, f.size, f.created_at, p.permission_type
                FROM files f
                JOIN permissions p ON f.id = p.file_id
                WHERE p.username = ? OR f.owner_username = ?
            """, (username, username))
            return cursor.fetchall()

    def download_file(self, file_id, username, dest_dir):
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            # Check permission
            cursor.execute("""
                SELECT f.filename, f.encrypted_filename
                FROM files f
                JOIN permissions p ON f.id = p.file_id
                WHERE f.id = ? AND p.username = ?
            """, (file_id, username))
            row = cursor.fetchone()
            
            if not row:
                return False, "Access denied or file not found."
            
            filename, encrypted_filename = row
            src_path = os.path.join(self.storage_dir, encrypted_filename)
            dest_path = os.path.join(dest_dir, filename)
            
            self.encryption.decrypt_file(src_path, dest_path)
            return True, f"File downloaded and decrypted to {dest_path}"

    def share_file(self, file_id, owner_username, target_username, permission='read'):
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            # Check if requester is owner
            cursor.execute("SELECT owner_username FROM files WHERE id = ?", (file_id,))
            row = cursor.fetchone()
            if not row or row[0] != owner_username:
                return False, "Only the owner can share the file."
            
            try:
                cursor.execute(
                    "INSERT INTO permissions (file_id, username, permission_type) VALUES (?, ?, ?)",
                    (file_id, target_username, permission)
                )
                conn.commit()
                return True, f"File shared with {target_username}."
            except sqlite3.IntegrityError:
                return False, f"User {target_username} already has access."
