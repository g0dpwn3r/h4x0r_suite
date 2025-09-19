import os
import sys
import shlex
import argparse
from urllib.parse import urlparse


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
    from bugbounty import ChaosDataExtractor
    import enhanced_scanner
    from finder import finder
    from hidder import FileEncryptor
    from lookup import WhoisLookupTool
    import scanner
    from selenium_zoomeye_scraper import extract_ips_with_selenium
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
  _   _   _   _   _   _     _   _   _   _   _     _   _   _   _   _   _
 / \ / \ / \ / \ / \ / \   / \ / \ / \ / \ / \   / \ / \ / \ / \ / \ / \
( H | 4 | X | 0 | R | S ) ( S | U | I | T | E ) ( V | 1 | . | 0 | . | 0 )
 \_/ \_/ \_/ \_/ \_/ \_/   \_/ \_/ \_/ \_/ \_/   \_/ \_/ \_/ \_/ \_/ \_/

"""
    print(header)


def run_script(script_name: str, args_list: list):
    """
    Executes a script with the given arguments.
    """
    try:
        if not args_list:
            raise ValueError("No arguments provided for the script.")

        # The first argument in args_list is the target
        target = args_list[0]

        print(f"\n[*] Running {script_name} with arguments: {' '.join(args_list)}")

        if script_name == "scanner.py":
            # Use argparse to correctly parse arguments for the basic scanner
            parser = argparse.ArgumentParser()
            parser.add_argument("target", help="The target URL or a file with targets")
            parser.add_argument("--full-port-scan", action="store_true",
                                help="Perform a full port scan on all 65535 ports")
            parser.add_argument("-o", "--output", default="scan_results", help="Output directory")
            parser.add_argument("--cve-db", default="nvdcve-1.1-2025.json", help="Path to the CVE database JSON file.")

            # Use a try-except block to handle cases where `shlex.split` might fail on malformed input
            try:
                parsed_args = parser.parse_args(args_list)
            except SystemExit:
                print("\n[-] Invalid arguments provided for scanner.py. Please check the required flags.")
                return

            # Call the main entry point of the scanner.py script with the parsed arguments
            scanner.main_from_main(parsed_args)

        elif script_name == "enhanced_scanner.py":
            parser = argparse.ArgumentParser()
            parser.add_argument("target", help="Target URL to scan")
            parser.add_argument("-o", "--output", default="scan_results")
            parser.add_argument("-t", "--threads", type=int, default=10)
            parser.add_argument("--dirs-only", action="store_true")
            parser.add_argument("--nuclei-only", action="store_true")
            parser.add_argument("--cve-db", default="nvdcve-1.1-2025.json")

            try:
                parsed_args = parser.parse_args(args_list)
            except SystemExit:
                print("\n[-] Invalid arguments provided for enhanced_scanner.py. Please check the required flags.")
                return

            # Call the main entry point of the enhanced_scanner.py script
            enhanced_scanner.main_from_main(parsed_args)

        print("\n[+] Script execution completed. Returning to the main menu.")
        create_main_menu()

    except Exception as e:
        print(f"\nAn error occurred during script execution: {e}")
        # Optionally, you can log the traceback for better debugging
        # import traceback
        # print(traceback.format_exc())
        create_main_menu()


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
        "4. Hacker Tools",
        "5. Whois Lookup Tool",
        "6. Subdomain Finder",
        "7. Web Directory Buster",
        "8. File Encryptor/Decryptor (Hidder)",
        "9. Passive Subdomain Enumeration"
    ]
    for option in menu_options:
        print(f"  {option}")

    while True:
        try:
            choice = input("\nEnter your choice (0-9): >? ")
            choice = int(choice)

            if choice == 0:
                print("[*] Exiting H4x0r Suite. Goodbye!")
                sys.exit(0)

            elif choice == 1:
                print("\n[*] Starting Web Scraper...")
                target = input("Enter the URL to scrape: >? ")
                scraper = HackerTools()
                scraper.scrape_links(target)
                create_main_menu()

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
                print("\n[*] Starting Hacker Tools...")
                tool = HackerTools()
                tool.run()
                create_main_menu()

            elif choice == 5:
                print("\n[*] Starting Whois Lookup Tool...")
                target = input("Enter the domain or IP address for Whois lookup: >? ")
                lookup = WhoisLookupTool()
                lookup.lookup(target)
                create_main_menu()

            elif choice == 6:
                print("\n[*] Starting Subdomain Finder...")
                domain = input("Enter the root domain to find subdomains for: >? ")
                finder_instance = finder.finder()
                finder_instance.find_subdomains(domain)
                create_main_menu()

            elif choice == 7:
                print("\n[*] Starting Web Directory Buster...")
                target = input("Enter the URL to perform a directory scan on: >? ")
                # The user's provided file has this as a direct call.
                # To maintain functionality while providing the fix, this is left as-is.
                EnhancedScanner(target).enumerate_directories()
                create_main_menu()

            elif choice == 8:
                print("\n[*] Starting File Encryptor/Decryptor...")
                mode = input("Enter mode (encrypt/decrypt): >? ")
                file_path = input("Enter file path: >? ")
                password = input("Enter password: >? ")
                FileEncryptor.run(mode, file_path, password)
                create_main_menu()

            elif choice == 9:
                print("\n[*] Starting Passive Subdomain Enumeration...")
                target = input("Enter the target wildcard domain (e.g., *.google.com): >? ")
                extract_ips_with_selenium(target)
                create_main_menu()

            else:
                print("\n[!] Invalid choice. Please enter a number between 0 and 9.")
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
