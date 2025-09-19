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

    inc_path = os.path.join(base_path, 'inc')
    if inc_path not in sys.path:
        sys.path.insert(0, inc_path)


# Call this function at the very beginning to ensure imports work
setup_paths()

# Now, import all the necessary modules from the 'inc' directory
try:
    from bugbounty import ChaosDataExtractor
    from enhanced_scanner import EnhancedScanner
    from finder import finder
    from hidder import FileEncryptor
    from lookup import WhoisLookupTool
    from scanner import scanner
    from selenium_zoomeye_scraper import extract_ips_with_selenium
    from scraper import HackerTools
except ImportError as e:
    print(
        f"Error: Could not import a necessary module from the 'inc' directory. Make sure the files are correctly placed.")
    print(f"Details: {e}")
    sys.exit(1)


def create_main_menu():
    """
    Displays the main menu and collects user input for script selection and arguments.
    Returns the selected script name and a list of its arguments.
    """
    print("\nWelcome to the Main Menu!")
    print("Please select a script to run:")
    print("1. Big ip Scraper finds every ip")
    print("2. Bugbounty scraper")
    print("3. Quick Vulnerability Scanner")
    print("4. lookup whois")
    print("5. Finder is for subdomains")
    print("6. HIDDER hides your viruses")
    print("7. ZoomEye IP Scraper (Selenium)")
    print("8. Deep Vulnerability Scanner (Directories + Nuclei)")
    print("9. Web Vulnerability Scanner (XSS, SQLi, etc.)")
    print("!Exit")

    while True:
        choice = input("\nEnter your choice (1-8): ").strip()

        # We will collect arguments for each script as a list of strings,
        # mirroring how they would be passed on the command line.
        args_list = []

        if choice == '1':
            print("\n[!] Big ip Scraper: Scans IPs from a file, a list, or for random hostnames.")
            # For this script, we need to manually build the args list for HackerTools' parse_args()
            ip_file = input("Enter path to a file with IP addresses (leave empty to skip): ").strip()
            if ip_file:
                args_list.extend(['--ip-file', ip_file])
            else:
                num_hosts = input("Enter number of random hosts to generate (default is 0): ").strip()
                if num_hosts:
                    args_list.extend(['--num-hosts', num_hosts])
            ports = input(
                "Enter ports to scan (e.g., 80,443) or 'all' for all ports (leave empty for default): ").strip()
            if ports:
                args_list.extend(['--ports', ports])
            output = input("Enter output file name (default is 'output.txt'): ").strip()
            if output:
                args_list.extend(['--output', output])
            return 'scraper', args_list

        elif choice == '2':
            print("\n[!] Bugbounty Scraper: Extracts domain names and IPs from ProjectDiscovery's Chaos dataset.")
            directory = input("Enter output directory (default: 'output'): ").strip()
            if directory:
                args_list.extend(['-d', directory])
            output = input("Enter output file name (default: 'all_targets.txt'): ").strip()
            if output:
                args_list.extend(['-o', output])
            processes = input("Enter number of processes (default: 30): ").strip()
            if processes:
                args_list.extend(['-c', processes])
            return 'bugbounty', args_list

        elif choice == '3':
            print("\n[!] Quick scanner:")
            target_type = input("Scan a single target or a file? (target/file): ").strip().lower()
            if target_type == 'target':
                target = input("Enter the target URL or hostname: ").strip()
                if target:
                    args_list.append(target)
            elif target_type == 'file':
                file_path = input("Enter the path to the target list file: ").strip()
                if file_path:
                    args_list.extend(['-f', file_path])
            else:
                print("Invalid choice. Returning to main menu.")
                continue

            if input("Perform a full port scan (1-65536)? (yes/no): ").strip().lower() == 'yes':
                args_list.append('--full-port-scan')

            output = input("Enter the output directory (default: 'scan_results'): ").strip()
            if output:
                args_list.extend(['-o', output])

            if input("Resume scan from a previous run? (yes/no): ").strip().lower() == 'yes':
                args_list.append('--resume')

            cve_db = input("Enter path to CVE database JSON file (default: 'nvdcve-1.1-2025.json'): ").strip()
            if cve_db:
                args_list.extend(['--cve-db', cve_db])

            threads = input("Enter number of parallel threads (default: 5): ").strip()
            if threads:
                args_list.extend(['-t', threads])

            batch_size = input("Enter batch size for processing large lists (default: 50): ").strip()
            if batch_size:
                args_list.extend(['--batch-size', batch_size])
            return 'scanner', args_list

        elif choice == '4':
            print("\n[!] Whois Lookup: Performs a lookup for a given target.")
            target = input("Enter the target IP or domain name: ").strip()
            if target:
                args_list.extend(['-t', target])
            return 'lookup', args_list

        elif choice == '5':
            print("\n[!] Subdomain Finder: Finds subdomains for a domain using crt.sh.")
            domain = input("Enter the domain to find subdomains for: ").strip()
            if domain:
                args_list.extend(['-d', domain])
            return 'finder', args_list

        elif choice == '6':
            print("\n[!] Hidder: Encrypts a file and creates a Python loader.")
            file_path = input("Enter the path to the file to encrypt: ").strip()
            output_loader = input("Enter the output path for the loader script: ").strip()
            args_list.extend([file_path, output_loader])
            extension = input(
                "Enter the file extension for the extracted file (e.g., exe, py) (leave empty for auto-detect): ").strip()
            if extension:
                args_list.extend(['-e', extension])
            key = input("Enter the Blowfish key as a hex string (leave empty for default key): ").strip()
            if key:
                args_list.extend(['--key', key])
            return 'hidder', args_list

        elif choice == '7':
            print("\n[!] ZoomEye Scraper: Scrapes IPs from ZoomEye using Selenium.")
            query = input("Enter ZoomEye search query (e.g., 'Windows && SMB'): ").strip()
            if query:
                args_list.extend(['-q', shlex.quote(query)])
            pages = input("Enter number of pages to scrape (default: 3): ").strip()
            if pages:
                args_list.extend(['-p', pages])
            output = input("Enter output file name (default: 'zoomeye_selenium_ips.txt'): ").strip()
            if output:
                args_list.extend(['--output', output])
            if input("Run browser in visible mode? (yes/no): ").strip().lower() == 'yes':
                args_list.append('--no-headless')
            return 'zoomeye', args_list

        elif choice == '8':
            print("\n[!] Deep scanner.")
            target = input("Enter the target URL to scan: ").strip()
            args_list.append(target)

            output = input("Enter the output directory (default: 'scan_results'): ").strip()
            if output:
                args_list.extend(['-o', output])

            threads = input("Enter number of threads for directory enumeration (default: 10): ").strip()
            if threads:
                args_list.extend(['-t', threads])

            scan_type = input("Choose scan type (dirs-only, nuclei-only, or full): ").strip().lower()
            if scan_type == 'dirs-only':
                args_list.append('--dirs-only')
            elif scan_type == 'nuclei-only':
                args_list.append('--nuclei-only')

            cve_db = input("Enter path to CVE database JSON file (default: 'nvdcve-1.1-2025.json'): ").strip()
            if cve_db:
                args_list.extend(['--cve-db', cve_db])
            return 'enhanced_scanner', args_list
        elif choice == '9':
            target = input("Enter target URL for web vulnerability scan: ").strip()
            return 'inc/webvulnerabilityscanner.py', target
        else:
            print("\nExiting...")
            sys.exit(0)


def run_script(script_name, args_list):
    """Parses arguments and runs the selected script's main function."""
    print(f"\n[*] Running {script_name} with arguments: {' '.join(args_list)}")

    try:
        # Create a parser for the script and run its main function with the arguments
        if script_name == 'scraper':
            parser = argparse.ArgumentParser()
            parser.add_argument('--ports')
            parser.add_argument('--output')
            parser.add_argument('--num-hosts', type=int)
            parser.add_argument('--ip-file')
            parsed_args = parser.parse_args(args_list)

            ports_arg = parsed_args.ports
            output_file_arg = parsed_args.output
            num_hosts_arg = parsed_args.num_hosts if parsed_args.num_hosts is not None else 0
            ips_arg = []
            if parsed_args.ip_file:
                with open(parsed_args.ip_file, 'r', encoding='utf-8') as f:
                    ips_arg = [line.strip() for line in f if line.strip() and not line.strip().startswith('#')]

            if not ips_arg and num_hosts_arg == 0:
                print("Error: You must specify either --ip-file or --num-hosts.")
                return

            scanner_instance = HackerTools(ports_arg, output_file_arg, num_hosts_arg, ips_arg)
            scanner_instance.run_scan()

        elif script_name == 'bugbounty':
            parser = argparse.ArgumentParser()
            parser.add_argument('-d', '--directory', default='output')
            parser.add_argument('-o', '--output', default='all_targets.txt')
            parser.add_argument('-c', '--processes', type=int, default=30)
            parsed_args = parser.parse_args(args_list)

            extractor = ChaosDataExtractor(parsed_args.directory, parsed_args.output, parsed_args.processes)
            extractor.run()

        elif script_name == 'scanner':
            parser = argparse.ArgumentParser()
            parser.add_argument("target", nargs='?', help="The target hostname or URL to scan.")
            parser.add_argument("-f", "--file", help="Path to a file containing a list of target URLs/IPs to scan.")
            parser.add_argument("--full-port-scan", action="store_true")
            parser.add_argument("-o", "--output", default="scan_results")
            parser.add_argument("--resume", action="store_true")
            parser.add_argument("--cve-db", default="nvdcve-1.1-2025.json")
            parser.add_argument("-t", "--threads", type=int, default=5)
            parser.add_argument("--batch-size", type=int, default=50)
            parsed_args = parser.parse_args(args_list)

            if parsed_args.file:
                with open(parsed_args.file, 'r', encoding='utf-8') as f:
                    targets = [line.strip() for line in f if line.strip()]

                # Process targets from file
                for target in targets:
                    if not target.startswith(('http://', 'https://')):
                        target = 'http://' + target

                    # Instantiate scanner and resolve/scan the target
                    scanner_instance = scanner(
                        hostname=target,
                        all_ports=parsed_args.full_port_scan,
                        output_dir=parsed_args.output,
                        cve_db_path=parsed_args.cve_db
                    )

                    # The resolve method handles both regular hosts and wildcards by calling scan()
                    scanner_instance.resolve(target)

            elif parsed_args.target:
                # Process single target
                if not parsed_args.target.startswith(('http://', 'https://')):
                    parsed_args.target = 'http://' + parsed_args.target

                scanner_instance = scanner(
                    hostname=parsed_args.target,
                    all_ports=parsed_args.full_port_scan,
                    output_dir=parsed_args.output,
                    cve_db_path=parsed_args.cve_db
                )
                scanner_instance.resolve(parsed_args.target)
            else:
                print("Error: You must provide either a single target or a file with targets.")

        elif script_name == 'lookup':
            parser = argparse.ArgumentParser()
            parser.add_argument("-t", "--target", required=True)
            parsed_args = parser.parse_args(args_list)

            lookup_tool = WhoisLookupTool()
            lookup_tool.lookup(parsed_args.target)

        elif script_name == 'finder':
            parser = argparse.ArgumentParser()
            parser.add_argument("-d", "--domain", required=True)
            parsed_args = parser.parse_args(args_list)

            finder_tool = finder()
            finder_tool.find_subdomains(parsed_args.domain)

        elif script_name == 'hidder':
            # This script doesn't use argparse the same way, so we'll handle it manually
            if len(args_list) < 2:
                print("Error: hidder requires a file path and an output loader path.")
                return
            file_path, output_loader = args_list[0], args_list[1]
            key = None
            extension = None
            if '--key' in args_list:
                key = args_list[args_list.index('--key') + 1].encode('utf-8')
            if '-e' in args_list:
                extension = args_list[args_list.index('-e') + 1]

            # The FileEncryptor class needs a key to be initialized
            encryptor = FileEncryptor(key=key if key else b"DefaultBlowfishKey123")
            encoded_data = encryptor.encrypt_and_encode(file_path)
            encryptor.generate_loader(encoded_data, extension, output_loader)

        elif script_name == 'zoomeye':
            parser = argparse.ArgumentParser()
            parser.add_argument('-q', '--query')
            parser.add_argument('-p', '--pages', type=int)
            parser.add_argument('-o', '--output')
            parser.add_argument('--no-headless', action='store_true')
            parsed_args = parser.parse_args(args_list)

            ips = extract_ips_with_selenium(
                query=parsed_args.query or '(os="Windows" && service="smb") || (os="Windows" && app="MS10-061")',
                pages=parsed_args.pages or 3,
                headless=not parsed_args.no_headless
            )
            if ips:
                output_file = parsed_args.output or 'zoomeye_selenium_ips.txt'
                with open(output_file, 'w') as f:
                    for ip in ips:
                        f.write(f"{ip}\n")
                print(f"[*] Found {len(ips)} unique IPs and saved to {output_file}.")

        elif script_name == 'enhanced_scanner':
            parser = argparse.ArgumentParser()
            parser.add_argument("target", help="Target URL to scan")
            parser.add_argument("-o", "--output", default="scan_results")
            parser.add_argument("-t", "--threads", type=int, default=10)
            parser.add_argument("--dirs-only", action="store_true")
            parser.add_argument("--nuclei-only", action="store_true")
            parser.add_argument("--cve-db", default="nvdcve-1.1-2025.json")
            parsed_args = parser.parse_args(args_list)

            scanner_instance = EnhancedScanner(
                target=parsed_args.target,
                output_dir=parsed_args.output,
                threads=parsed_args.threads,
                cve_db_path=parsed_args.cve_db
            )

            if parsed_args.dirs_only:
                scanner_instance.enumerate_directories()
            elif parsed_args.nuclei_only:
                scanner_instance.run_nuclei_scan()
            else:
                scanner_instance.start_full_scan()

        print("\n[+] Script execution completed. Returning to the main menu.")
        create_main_menu()

    except Exception as e:
        print(f"\nAn error occurred during script execution: {e}")
        # Optionally, you can log the traceback for better debugging
        # import traceback
        # print(traceback.format_exc())


if __name__ == '__main__':
    script_name, args = create_main_menu()
    run_script(script_name, args)