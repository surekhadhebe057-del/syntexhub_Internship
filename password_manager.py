
import os
import json
import base64
import tempfile
from pathlib import Path
from getpass import getpass

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

VAULT_FILE = Path("vault.json")
ITERATIONS = 600000


# Generate encryption key from master password
def generate_key(master_password, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS
    )

    key = base64.urlsafe_b64encode(
        kdf.derive(master_password.encode())
    )

    return key


# Save encrypted data
def save_vault(data, master_password, salt):
    key = generate_key(master_password, salt)
    fernet = Fernet(key)

    encrypted_data = fernet.encrypt(
        json.dumps(data).encode()
    )

    vault = {
        "salt": base64.b64encode(salt).decode(),
        "data": encrypted_data.decode()
    }

    fd, temp_name = tempfile.mkstemp(
        dir=".",
        prefix="vault_"
    )

    try:
        os.fchmod(fd, 0o600)

        with os.fdopen(fd, "w") as file:
            json.dump(vault, file)

        os.replace(temp_name, VAULT_FILE)
        os.chmod(VAULT_FILE, 0o600)

    except Exception:
        if os.path.exists(temp_name):
            os.remove(temp_name)
        raise


# Load and decrypt vault
def load_vault(master_password):
    with open(VAULT_FILE, "r") as file:
        vault = json.load(file)

    salt = base64.b64decode(vault["salt"])
    encrypted_data = vault["data"].encode()

    key = generate_key(master_password, salt)
    fernet = Fernet(key)

    decrypted_data = fernet.decrypt(encrypted_data)

    return json.loads(decrypted_data.decode()), salt


# Add password
def add_password(data, master_password, salt):
    website = input("Enter website: ").strip()
    username = input("Enter username: ").strip()
    password = getpass("Enter password: ")

    if not website or not username or not password:
        print("All fields are required.")
        return

    data.append({
        "website": website,
        "username": username,
        "password": password
    })

    save_vault(data, master_password, salt)
    print("Password saved successfully!")


# Retrieve password
def retrieve_password(data):
    website = input("Enter website: ").strip().lower()

    for item in data:
        if item["website"].lower() == website:
            print("Website:", item["website"])
            print("Username:", item["username"])
            print("Password:", item["password"])
            return

    print("Entry not found.")


# Search password
def search_password(data):
    keyword = input("Enter website to search: ").strip().lower()

    found = False

    for item in data:
        if keyword in item["website"].lower():
            print("Website:", item["website"])
            print("Username:", item["username"])
            print("Password: [hidden]")
            found = True

    if not found:
        print("No matching entry found.")


# Delete password
def delete_password(data, master_password, salt):
    website = input("Enter website to delete: ").strip().lower()

    for item in data:
        if item["website"].lower() == website:
            confirm = input("Delete this entry? (yes/no): ")

            if confirm.lower() == "yes":
                data.remove(item)
                save_vault(data, master_password, salt)
                print("Entry deleted.")
            else:
                print("Deletion cancelled.")

            return

    print("Entry not found.")


# Main program
def main():
    print("================================")
    print("       PASSWORD MANAGER")
    print("================================")

    if VAULT_FILE.exists():
        master_password = getpass("Enter master password: ")

        try:
            data, salt = load_vault(master_password)
        except (InvalidToken, ValueError, KeyError, json.JSONDecodeError):
            print("Incorrect master password or invalid vault.")
            return
        except OSError:
            print("Could not read the vault file.")
            return

    else:
        print("Create a master password (minimum 12 characters).")

        master_password = getpass("New master password: ")

        if len(master_password) < 12:
            print("Master password is too short.")
            return

        confirm = getpass("Confirm master password: ")

        if master_password != confirm:
            print("Passwords do not match.")
            return

        salt = os.urandom(16)
        data = []

        save_vault(data, master_password, salt)
        print("Vault created successfully!")

    while True:
        print("\n----- MENU -----")
        print("1. Add password")
        print("2. Retrieve password")
        print("3. Search password")
        print("4. Delete password")
        print("5. Exit")

        choice = input("Enter your choice: ")

        try:
            if choice == "1":
                add_password(data, master_password, salt)

            elif choice == "2":
                retrieve_password(data)

            elif choice == "3":
                search_password(data)

            elif choice == "4":
                delete_password(data, master_password, salt)

            elif choice == "5":
                print("Password Manager closed.")
                break

            else:
                print("Invalid choice. Try again.")

        except (OSError, ValueError):
            print("Operation failed. Check the vault and try again.")


if __name__ == "__main__":
    main()
