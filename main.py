import os
import sys
import shlex
import argparse


# Check if the script is running inside a PyInstaller bundle
# This allows it to find the bundled 'inc' directory
def setup_paths():
    """Sets up the correct paths for the script, whether running from source or a PyInstaller bundle."""
    if getattr(sys, 'frozen', False):
        # The script is running as a PyInstaller bundle
        base_path = sys._MEIPASS
    else:
        # The script is running from a regular Python environment
        base_path = os.path.dirname(os.path.abspath(__file__))

    Inc_path = os.path.join(base_path, 'inc')
    if Inc_path not in sys.path:
        sys.path.insert(0, Inc_path)


# Call this function at the very beginning to ensure imports work
setup_paths()

# Now, import all the necessary modules from the 'inc' directory
try:
    import scanner
    import enhanced_scanner
    import finder
    from bugbounty import ChaosDataExtractor
    from hidder import FileEncryptor
    from lookup import WhoisLookupTool
    from shell import shell
    from scraper import HackerTools
except ImportError as e:
    print(
        f"Error: Could not import a necessary module from the 'inc' directory. Make sure the files are correctly placed.")
    print(e)
    sys.exit(1)


def clear_screen():
    """Clears the terminal screen."""
    os.system('cls' if os.name == 'nt' else 'clear')


def create_menu_header():
    """Prints the header for the main menu."""
    header = r"""
  _  _  _  _  _  _  _
 | || || || || || || |
 |_||_||_||_||_||_||_|
 | || || || || || || |
 |_||_||_||_||_||_||_|
 | || || || || || || |
 |_||_||_||_||_||_||_|

"""
    print(header)


def run_script(script_name, args_list):
    """
    Voert een specifiek script uit met meegeleverde argumenten,
    gebaseerd op de naam van het script.
    """
    print(f"\n[*] Bezig met uitvoeren van {script_name} met argumenten: {' '.join(args_list)}")
    try:
        # Hier worden alle scripts gecentraliseerd
        if script_name == "scanner.py":
            scanner.main_from_main(args_list)
        elif script_name == "enhanced_scanner.py":
            enhanced_scanner.main_from_main(args_list)
        elif script_name == "scraper.py":
            parser = argparse.ArgumentParser(description="Web Scraper")
            parser.add_argument("target", help="URL om te scrapen")
            args = parser.parse_args(args_list)
            scraper = HackerTools()
            scraper.scrape_links(args.target)
            scraper.display_results()
        elif script_name == "lookup.py":
            parser = argparse.ArgumentParser(description="Whois Lookup Tool")
            parser.add_argument("target", help="URL of domein om op te zoeken")
            args = parser.parse_args(args_list)
            lookup_tool = WhoisLookupTool()
            lookup_tool.whois_lookup(args.target)
        elif script_name == "shell.py":
            parser = argparse.ArgumentParser(
                description="A tool that listens for a remote shell"
            )
            parser.add_argument('-ip', '--ip',
                                type=str,
                                required=True,
                                help="Host address for the shell to listen to"
                                )
            parser.add_argument('-p', '--port',
                                type=int,
                                required=True,
                                help="Port number for the shell to listen to")

            args = parser.parse_args(args_list)
            if hasattr(args, 'ip') and hasattr(args, 'port'):
                shell_instance = shell(args.ip, args.port)
                shell_instance.bind()
            else:
                print("[!] Failed to parse arguments. 'ip' or 'port' attributes missing.")
                sys.exit(1)
        elif script_name == "finder.py":
            parser = argparse.ArgumentParser(description="Finder find subdomains")
            parser.add_argument("-d", "--domain", help="Finder domain")
            args = parser.parse_args(args_list)
            f = finder.finder()
            f.find_subdomains(args.domain)

        elif script_name == "hidder.py":
            parser = argparse.ArgumentParser(description="Encrypt a file with Blowfish and generate a Python loader.")
            parser.add_argument("file_path", help="Path to the file to encrypt")
            parser.add_argument("output_loader", help="Path to output the Python loader script")
            parser.add_argument("-e", "--extension", help="File extension to use when extracting (e.g., exe, py, sh)",
                                required=False)
            parser.add_argument("--key", help="Blowfish key (hex string, max 56 bytes)", required=False)

            args = parser.parse_args(args_list)

            if args.key:
                try:
                    key = bytes.fromhex(args.key)
                except ValueError:
                    print("Invalid hex key format.")
                    sys.exit(1)
            else:
                # Use random key for security
                from Crypto.Random import get_random_bytes
                key = get_random_bytes(16)

            if args.extension:
                extension = args.extension.lstrip(".")
            else:
                _, ext = os.path.splitext(args.file_path)
                extension = ext.lstrip(".") or "bin"

            encryptor = FileEncryptor(key)
            encoded = encryptor.encrypt_and_encode(args.file_path)
            encryptor.generate_loader(encoded, extension, args.output_loader)
            print(f"Loader generated at {args.output_loader}")
    except Exception as e:
        print(f"\nEr is een fout opgetreden tijdens de uitvoering van het script: {e}")

    print("\n[+] Scriptuitvoering voltooid. Keert terug naar het hoofdmenu.")
    input("Druk op Enter om verder te gaan...")


def create_main_menu():
    """
    Presents the main menu and handles user input.
    """
    clear_screen()
    create_menu_header()

    print("Choose a tool to run:")
    menu_options = [
        "0. Exit",
        "1. Web Scraper",
        "2. Vulnerability Scanner (Basic)",
        "3. Enhanced Vulnerability Scanner",
        "4. Whois lookup",
        "5. Start a shell",
        "6. Subdomain Finder",
        "7. Hidder tools"
    ]
    for option in menu_options:
        print(f"  {option}")

    while True:
        try:
            choice = input("\nEnter your choice (0-7): >? ")
            choice = int(choice)

            if choice == 0:
                print("[*] Exiting H4x0r Suite. Goodbye!")
                sys.exit(0)

            elif choice == 1:
                print("\n[*] Starting Web Scraper...")
                target = input("Enter the URL to scrape: >? ")
                scraper = HackerTools()
                scraper.scrape_links(target)
                scraper.display_results()

            elif choice == 2:
                print("\n[*] Starting Basic Vulnerability Scanner...")
                print(" - To scan a single target, enter the URL.")
                print(" - To scan a file, enter the file path (e.g., targets.txt).")
                print(" - Optional arguments: --full-port-scan, --output, --cve-db")
                args_input = input("Enter arguments for the scanner: >? ")
                args_list = shlex.split(args_input)
                run_script("scanner.py", args_list)

            elif choice == 3:
                print("\n[*] Starting Enhanced Vulnerability Scanner...")
                print(" - To run a full scan on a target, enter the URL.")
                print(" - To scan a file, enter the file path (e.g., targets.txt).")
                print(" - Optional arguments: --threads, --dirs-only, --nuclei-only, --cve-db")
                args_input = input("Enter arguments for the scanner: >? ")
                args_list = shlex.split(args_input)
                run_script("enhanced_scanner.py", args_list)

            elif choice == 4:
                print("Lookup Tool")
                print("Find whois info")
                print("arguments are -t --target")
                args_input = input("Enter arguments for the scanner: >? ")
                args_list = shlex.split(args_input)
                run_script("lookup.py", args_list)

            elif choice == 5:
                print("Open a shell with me")
                print("Arguments are -ip target address -p target port")
                args_input = input("Enter arguments for the shell: >? ")
                args_list = shlex.split(args_input)
                run_script("shell.py", args_list)

            elif choice == 6:
                print("\n[*] Starting Subdomain Finder...")
                print("The arguments are -d --domain <domainname>")
                args_input = input("Enter arguments for the scanner: >? ")
                args_list = shlex.split(args_input)
                run_script("finder.py", args_list)

            elif choice == 7:
                print("Hider hides your files and viruses")
                print("file_path <file_path> output_loader <output file> -e --extension <file extension> --key <blowfishkey>")
                args_input = input("Enter arguments for the scraper: >? ")
                args_list = shlex.split(args_input)
                run_script("hidder.py", args_list)
            else:
                print("\n[!] Invalid choice. Please enter a number between 0 and 7.")
                continue

        except ValueError:
            print("\n[!] Invalid input. Please enter a number.")
        except KeyboardInterrupt:
            print("\n\n[*] Operation cancelled by user. Returning to main menu.")
            create_main_menu()


if __name__ == "__main__":
    try:
        create_main_menu()
    except KeyboardInterrupt:
        print("\n\n[*] Exiting H4x0r Suite. Goodbye!")
        sys.exit(0)
