import os
import getpass
from auth import AuthSystem
from file_manager import FileManager
from security import SecurityScanner
from tabulate import tabulate
import sys

def clear_screen():
    os.system('cls' if os.name == 'nt' else 'clear')

def print_banner():
    banner = """
    \033[94m
     ██████╗ ███████╗██████╗ ██████╗ ███████╗██╗██╗     ███████╗
    ██╔═══██╗██╔════╝██╔══██╗██╔══██╗██╔════╝██║██║     ██╔════╝
    ██║   ██║███████╗██████╔╝██████╔╝█████╗  ██║██║     █████╗  
    ██║   ██║╚════██║██╔═══╝ ██╔══██╗██╔══╝  ██║██║     ██╔══╝  
    ╚██████╔╝███████║██║     ██║  ██║███████╗██║███████╗███████╗
     ╚═════╝ ╚══════╝╚═╝     ╚═╝  ╚═╝╚══════╝╚═╝╚══════╝╚══════╝
    \033[92m
      S E C U R E   F I L E   M A N A G E M E N T   S Y S T E M
    \033[0m
    """
    print(banner)

class SecureFS_CLI:
    def __init__(self):
        self.auth = AuthSystem()
        self.fm = FileManager()
        self.current_user = None

    def run(self):
        while True:
            clear_screen()
            print_banner()
            if not self.current_user:
                print("1. Login")
                print("2. Register")
                print("3. Exit")
                choice = input("\nSelect Option: ")
                
                if choice == '1':
                    self.handle_login()
                elif choice == '2':
                    self.handle_register()
                elif choice == '3':
                    sys.exit()
            else:
                self.main_menu()

    def handle_register(self):
        print("\n--- Register ---")
        username = input("Username: ")
        if not SecurityScanner.validate_input(username, "Username")[0]:
            print("\033[91mError: Username too long.\033[0m")
            input("\nPress Enter to continue...")
            return
            
        password = getpass.getpass("Password: ")
        success, msg = self.auth.register(username, password)
        if success:
            print(f"\033[92m{msg}\033[0m")
            enable_2fa = input("Enable 2FA? (y/n): ")
            if enable_2fa.lower() == 'y':
                secret, uri = self.auth.enable_2fa(username)
                print(f"\n2FA Secret: {secret}")
                print(f"Optionally, use this URI for your authenticator app:\n{uri}")
                input("\nIMPORTANT: Store your secret safely. Press Enter to continue...")
        else:
            print(f"\033[91m{msg}\033[0m")
        input("\nPress Enter to continue...")

    def handle_login(self):
        print("\n--- Login ---")
        username = input("Username: ")
        password = getpass.getpass("Password: ")
        
        success, result = self.auth.login(username, password)
        if success:
            if result['two_fa_enabled']:
                code = input("Enter 2FA Code: ")
                if self.auth.verify_2fa(result['secret'], code):
                    self.current_user = username
                else:
                    print("\033[91mInvalid 2FA code.\033[0m")
            else:
                self.current_user = username
                
            if self.current_user:
                print(f"\n\033[92mWelcome, {username}!\033[0m")
        else:
            print(f"\033[91m{result}\033[0m")
        input("\nPress Enter to continue...")

    def main_menu(self):
        clear_screen()
        print_banner()
        print(f"User: \033[92m{self.current_user}\033[0m\n")
        print("1. Upload File")
        print("2. List My Files")
        print("3. Download/Decrypt File")
        print("4. Share File")
        print("5. Logout")
        
        choice = input("\nSelect Option: ")
        
        if choice == '1':
            self.handle_upload()
        elif choice == '2':
            self.handle_list()
        elif choice == '3':
            self.handle_download()
        elif choice == '4':
            self.handle_share()
        elif choice == '5':
            self.current_user = None
            
    def handle_upload(self):
        path = input("\nEnter file path to upload: ")
        if not os.path.exists(path):
            print("\033[91mFile does not exist.\033[0m")
        else:
            print("Scanning for threats...")
            safe, msg = SecurityScanner.scan_file(path)
            if safe:
                print("\033[92mSecurity scan passed.\033[0m Uploading and encrypting...")
                self.fm.upload_file(path, self.current_user)
                print("\033[92mFile uploaded successfully.\033[0m")
            else:
                print(f"\033[91mSecurity Alert: {msg}\033[0m")
        input("\nPress Enter to continue...")

    def handle_list(self):
        files = self.fm.list_files(self.current_user)
        if not files:
            print("\nNo files found.")
        else:
            headers = ["ID", "Filename", "Owner", "Size (bytes)", "Created At", "Permission"]
            print("\n" + tabulate(files, headers=headers, tablefmt="grid"))
        input("\nPress Enter to continue...")

    def handle_download(self):
        file_id = input("\nEnter File ID to download: ")
        dest_dir = input("Enter destination directory (default is current): ") or "."
        
        success, msg = self.fm.download_file(file_id, self.current_user, dest_dir)
        if success:
            print(f"\033[92m{msg}\033[0m")
        else:
            print(f"\033[91m{msg}\033[0m")
        input("\nPress Enter to continue...")

    def handle_share(self):
        file_id = input("\nEnter File ID to share: ")
        target = input("Enter target username: ")
        perm = input("Permission type (read/write, default read): ") or 'read'
        
        success, msg = self.fm.share_file(file_id, self.current_user, target, perm)
        if success:
            print(f"\033[92m{msg}\033[0m")
        else:
            print(f"\033[91m{msg}\033[0m")
        input("\nPress Enter to continue...")

if __name__ == "__main__":
    app = SecureFS_CLI()
    app.run()
