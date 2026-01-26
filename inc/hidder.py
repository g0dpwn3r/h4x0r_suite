import argparse
from Crypto.Cipher import Blowfish
from Crypto.Util.Padding import pad, unpad
import base64
import os
import sys
import tempfile
import subprocess
from Crypto.Random import get_random_bytes


class FileEncryptor:
    def __init__(self, key: bytes):
        if not (4 <= len(key) <= 56):
            raise ValueError("Key must be between 4 and 56 bytes for Blowfish")
        self.key = key

    def encrypt_and_encode(self, file_path: str) -> str:
        """Reads a file, encrypts it with Blowfish, and returns a base64-encoded string."""
        with open(file_path, 'rb') as f:
            data = f.read()

        cipher = Blowfish.new(self.key, Blowfish.MODE_CBC)
        ct_bytes = cipher.encrypt(pad(data, Blowfish.block_size))
        iv = cipher.iv
        encrypted = iv + ct_bytes
        encoded = base64.b64encode(encrypted).decode('utf-8')
        return encoded

    def generate_loader(self, encoded_data: str, extension: str, output_path: str):
        """Generates a Python loader script to decrypt and run the file."""
        loader_code = f"""
import base64
from Crypto.Cipher import Blowfish
from Crypto.Util.Padding import unpad
import os
import sys
import tempfile
import subprocess

key = {self.key!r}

def main():
    encoded = \"\"\"{encoded_data}\"\"\"
    encrypted = base64.b64decode(encoded)
    iv = encrypted[:8]
    cipher = Blowfish.new(key, Blowfish.MODE_CBC, iv=iv)
    decrypted = unpad(cipher.decrypt(encrypted[8:]), Blowfish.block_size)

    temp_dir = tempfile.gettempdir()
    # Use a unique temporary file name to avoid conflicts
    temp_file_path = os.path.join(temp_dir, os.urandom(8).hex() + '.' + '{extension}')

    with open(temp_file_path, 'wb') as f:
        f.write(decrypted)

    print(f"[*] Executing {{temp_file_path}}")

    try:
        # Use platform-specific methods to open/execute the file
        if '{extension}'.lower() == 'py':
            # Execute Python scripts with the Python interpreter
            subprocess.Popen([sys.executable, temp_file_path])
        elif sys.platform.startswith('win'):
            # On Windows, use os.startfile for general files
            os.startfile(temp_file_path)
        elif sys.platform.startswith('linux'):
            # On Linux, use xdg-open for general files
            subprocess.Popen(['xdg-open', temp_file_path])
        elif sys.platform.startswith('darwin'):
            # On macOS, use 'open' for general files
            subprocess.Popen(['open', temp_file_path])
        else:
            # Fallback for other OS or executable files
            os.chmod(temp_file_path, 0o755)
            subprocess.Popen([temp_file_path])
    except Exception as e:
        print(f"[!] Error executing file: {{e}}")
    finally:
        # The temporary file is not deleted immediately because the child process is still using it.
        # The OS will handle the cleanup of temporary files over time.
        pass

if __name__ == "__main__":
    main()
"""
        with open(output_path, 'w') as f:
            f.write(loader_code)


def add_arguments(parser: argparse.ArgumentParser):
    """Adds file encryption tool arguments to the parser."""
    parser.add_argument("file_path", help="Path to the file to encrypt")
    parser.add_argument("output_loader", help="Path to output the Python loader script")
    parser.add_argument("-e", "--extension", help="File extension to use when extracting (e.g., exe, py, sh)",
                        required=False)
    parser.add_argument("--key", help="Blowfish key (hex string, max 56 bytes)", required=False)

def run(args: argparse.Namespace):
    """Runs the file encryption tool."""
    if args.key:
        try:
            key = bytes.fromhex(args.key)
        except ValueError:
            print("Invalid hex key format.")
            sys.exit(1)
    else:
        # Generate a random key if none is provided
        key = get_random_bytes(16)

    if args.extension:
        extension = args.extension.lstrip(".")
    else:
        _, ext = os.path.splitext(args.file_path)
        extension = ext.lstrip(".") or "dat"

    encryptor = FileEncryptor(key)
    try:
        encoded_data = encryptor.encrypt_and_encode(args.file_path)
        encryptor.generate_loader(encoded_data, extension, args.output_loader)
        print(f"[*] Loader script '{args.output_loader}' created successfully with extension '.{extension}'.")
    except FileNotFoundError:
        print(f"[!] Error: The file '{args.file_path}' was not found.")
    except Exception as e:
        print(f"[!] An error occurred: {e}")

def main():
    """Main entry point for standalone execution."""
    parser = argparse.ArgumentParser(description="Encrypt a file with Blowfish and generate a Python loader.")
    add_arguments(parser)
    args = parser.parse_args()
    run(args)

if __name__ == "__main__":
    main()
