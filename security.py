import os

class SecurityScanner:
    # Simulated malware signatures (in a real scenario, these would be hashes or complex rules)
    MALWARE_SIGNATURES = [
        b"EVIL_VIRUS_123",
        b"\xde\xad\xbe\xef",
        b"MALICIOUS_PAYLOAD"
    ]
    
    # Thresholds for "buffer overflow" protection (simulated for file uploads)
    MAX_FILE_SIZE = 50 * 1024 * 1024  # 50MB
    MAX_METADATA_LENGTH = 256  # Max characters for filename/username

    @classmethod
    def scan_file(cls, path):
        """Scans a file for simulated malware signatures."""
        if not os.path.exists(path):
            return True, "File not found for scanning."
            
        size = os.path.getsize(path)
        if size > cls.MAX_FILE_SIZE:
            return False, f"Potential exploit detected: File size exceeding limits ({size} bytes)."
            
        with open(path, "rb") as f:
            content = f.read()
            for sig in cls.MALWARE_SIGNATURES:
                if sig in content:
                    return False, f"Malware detected! Signature match: {sig.hex()}"
        
        return True, "Security scan passed."

    @classmethod
    def validate_input(cls, user_input, field_name="Input"):
        """Protects against buffer-related exploits by validating input length."""
        if len(user_input) > cls.MAX_METADATA_LENGTH:
            return False, f"{field_name} is too long. Possible exploit attempt."
        return True, "Validation passed."
