import os
import sys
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
    from inc import scanner
    from inc import enhanced_scanner
    from inc import finder
    from inc import hidder
    from inc import lookup
    from inc import shell
    from inc import scraper
    from inc import bugbounty
except ImportError as e:
    print(
        f"Error: Could not import a necessary module from the 'inc' directory. Make sure the files are correctly placed.")
    print(e)
    sys.exit(1)

def main():
    parser = argparse.ArgumentParser(
        description="H4x0r Suite - A collection of educational cybersecurity tools.\nRun 'python main.py <tool> -h' for help on a specific tool.",
        formatter_class=argparse.RawTextHelpFormatter
    )
    subparsers = parser.add_subparsers(dest='tool', help='Available tools', required=True)

    # --- 1. Web Scraper ---
    scraper_parser = subparsers.add_parser('scrape', help='Extract links from a website.')
    scraper.add_arguments(scraper_parser)
    scraper_parser.set_defaults(func=scraper.run)

    # --- 2. Basic Scanner ---
    scanner_parser = subparsers.add_parser('scan', help='Run the basic vulnerability scanner.')
    scanner_parser.add_argument('scanner_args', nargs=argparse.REMAINDER, help='Arguments for the basic scanner (e.g., example.com --full-port-scan)')
    scanner_parser.set_defaults(func=lambda args: scanner.main_from_main(args.scanner_args))

    # --- 3. Enhanced Scanner ---
    enhanced_scanner_parser = subparsers.add_parser('escan', help='Run the enhanced vulnerability scanner.')
    enhanced_scanner_parser.add_argument('escanner_args', nargs=argparse.REMAINDER, help='Arguments for the enhanced scanner (e.g., example.com --threads 20)')
    enhanced_scanner_parser.set_defaults(func=lambda args: enhanced_scanner.main_from_main(args.escanner_args))

    # --- 4. Whois Lookup ---
    lookup_parser = subparsers.add_parser('lookup', help='Retrieve domain registration information.')
    lookup.add_arguments(lookup_parser)
    lookup_parser.set_defaults(func=lookup.run)

    # --- 5. Shell Listener ---
    shell_parser = subparsers.add_parser('shell', help='Start a reverse shell listener.')
    shell.add_arguments(shell_parser)
    shell_parser.set_defaults(func=shell.run)

    # --- 6. Subdomain Finder ---
    finder_parser = subparsers.add_parser('find', help='Find subdomains for a domain.')
    finder.add_arguments(finder_parser)
    finder_parser.set_defaults(func=finder.run)

    # --- 7. File Hidder ---
    hidder_parser = subparsers.add_parser('hide', help='Encrypt a file and generate a loader.')
    hidder.add_arguments(hidder_parser)
    hidder_parser.set_defaults(func=hidder.run)

    # --- 8. Bug Bounty Data Extractor ---
    bounty_parser = subparsers.add_parser('bounty', help='Extract bug bounty targets from Chaos dataset.')
    bugbounty.add_arguments(bounty_parser)
    bounty_parser.set_defaults(func=bugbounty.run)

    if len(sys.argv) == 1:
        parser.print_help(sys.stderr)
        sys.exit(1)

    try:
        args = parser.parse_args()
        # Execute the function associated with the chosen sub-command
        args.func(args)
    except Exception as e:
        print(f"\nAn error occurred: {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n[*] Exiting H4x0r Suite. Goodbye!")
        sys.exit(0)
