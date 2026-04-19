import os
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import base64

class EncryptionEngine:
    def __init__(self, master_key_path="master.key"):
        self.master_key_path = master_key_path
        self.key = self._load_or_generate_key()
        self.fernet = Fernet(self.key)

    def _load_or_generate_key(self):
        if os.path.exists(self.master_key_path):
            with open(self.master_key_path, "rb") as key_file:
                return key_file.read()
        else:
            key = Fernet.generate_key()
            with open(self.master_key_path, "wb") as key_file:
                key_file.write(key)
            return key

    def encrypt_data(self, data: bytes) -> bytes:
        """Encrypts raw bytes data."""
        return self.fernet.encrypt(data)

    def decrypt_data(self, encrypted_data: bytes) -> bytes:
        """Decrypts encrypted bytes data."""
        return self.fernet.decrypt(encrypted_data)

    def encrypt_file(self, input_path, output_path):
        """Encrypts a file and saves it to output_path."""
        with open(input_path, "rb") as f:
            data = f.read()
        encrypted_data = self.encrypt_data(data)
        with open(output_path, "wb") as f:
            f.write(encrypted_data)

    def decrypt_file(self, input_path, output_path):
        """Decrypts a file and saves it to output_path."""
        with open(input_path, "rb") as f:
            encrypted_data = f.read()
        decrypted_data = self.decrypt_data(encrypted_data)
        with open(output_path, "wb") as f:
            f.write(decrypted_data)

    @staticmethod
    def derive_key_from_password(password: str, salt: bytes) -> bytes:
        """Derives a Fernet-compatible key from a password and salt."""
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000,
        )
        key = base64.urlsafe_b64encode(kdf.derive(password.encode()))
        return key
