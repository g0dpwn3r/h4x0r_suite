# inc/scanner.py (Main Orchestrator)
import socket
from typing import Any, List
import argparse
import os
import re
from urllib.parse import urlparse, urljoin
from tqdm import tqdm
import json
import requests
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
import sys

# Corrected relative imports for the modules within the 'inc' package
import utils
import vulnerability_checks
import port_scanner
import cve_checker
import report_generator
import finder


class scanner:
    def __init__(self, hostname: str, all_ports: bool = False, output_dir: str = "scan_results",
                 cve_db_path: str = "nvdcve-1.1-2025.json"):
        self.hostname = utils.utils.normalize_url(hostname)
        self.output_dir = output_dir
        self.results = {}
        self.is_valid_target = True

        self.common_dirs = [
            'admin', 'administrator', 'wp-admin', 'wp-content', 'wp-includes',
            'login', 'dashboard', 'panel', 'control', 'cpanel', 'phpmyadmin',
            'backup', 'backups', 'old', 'test', 'dev', 'staging', 'api',
            'uploads', 'files', 'images', 'css', 'js', 'assets', 'static',
            'config', 'conf', 'configuration', 'settings', 'setup',
            'robots.txt', '.git', '.svn', '.hg', 'sitemap.xml', 'crossdomain.xml'
        ]

    def _get_target_ip(self):
        """
        Resolves the target hostname to an IP address.
        """
        try:
            target_netloc = urlparse(self.hostname).netloc
            ip = socket.gethostbyname(target_netloc)
            return ip
        except (socket.gaierror, socket.timeout, UnicodeError) as e:
            tqdm.write(f"[-] Invalid target '{self.hostname}': {e}")
            self.is_valid_target = False
            return None

    def _save_to_file(self):
        """
        Saves the scan results to a JSON file.
        """
        if not os.path.exists(self.output_dir):
            os.makedirs(self.output_dir)

        filename = os.path.join(self.output_dir, f"{urlparse(self.hostname).netloc}_scan.json")
        with open(filename, 'w') as f:
            json.dump(self.results, f, indent=4)
        tqdm.write(f"[+] Results saved to {filename}")

    def _resolve(self, target):
        """
        Public method to resolve a target and check its validity.
        """
        return self._get_target_ip() is not None

    def scan(self):
        """
        Conducts a full vulnerability scan on the target.
        """
        if not self.is_valid_target:
            tqdm.write(f"[-] Skipping scan for invalid target: {self.hostname}")
            return

        tqdm.write(f"[*] Starting full scan for: {self.hostname}")

        # Initialize and run modules
        port_scanner_instance = port_scanner.port_scanner(self.hostname)
        vuln_checker_instance = vulnerability_checks.vulnerability_checks(self.hostname)
        cve_checker_instance = cve_checker.cve_checker(self.cve_db_path)
        report_generator_instance = report_generator.report_generator(self.output_dir)

        # Port scan
        self.results['ports'] = port_scanner_instance.scan_common_ports()

        # Technology detection
        self.results['technologies'] = vuln_checker_instance.detect_technologies()

        # Vulnerability checks
        self.results.update(vuln_checker_instance.run_all_checks())

        # CVE checking for detected technologies
        for tech in self.results.get('technologies', []):
            cve_results = cve_checker_instance.check_cves_for_product(tech)
            if cve_results:
                self.results['cve_results'] = cve_results
                break  # Only check the first one for simplicity

        # Report generation
        report_generator_instance.generate_report(self.results)

        tqdm.write("[+] Scan completed.")
        self._save_to_file()


def main_from_main(args):
    """
    Main entry point for scanner.py when called from main.py.
    """
    # Check if the target is a file
    if os.path.isfile(args.target):
        print(f"[*] Starting batch scan from file: {args.target}")
        with open(args.target, 'r', encoding='utf-8') as f:
            domains = [line.strip() for line in f if line.strip()]

        if not domains:
            print("[-] The provided file is empty. Exiting.")
            return

        for domain in tqdm(domains, desc="Scanning domains from file"):
            # Wildcard domains found in a file need to be handled separately
            if '*' in domain:
                try:
                    # Robustly extract the root domain, removing any prefixes and the wildcard
                    root_domain = domain.replace('*.', '').lstrip('http://').lstrip('https://').strip('/')
                    print(f"[*] Querying crt.sh for subdomains of: {root_domain}...")

                    subdomain_finder = finder.finder()
                    found_subdomains = subdomain_finder.find_subdomains(root_domain)

                    if not found_subdomains:
                        print(f"[!] No subdomains found for {root_domain}. Skipping.")
                        continue

                    print(f"[+] Found {len(found_subdomains)} subdomains. Starting scans...")

                    for subdomain in tqdm(found_subdomains, desc="Scanning subdomains"):
                        target_url = utils.utils.normalize_url(subdomain)
                        print(f"\n[*] Starting scan for discovered subdomain: {target_url}")
                        basic_scanner = scanner(target_url, args.full_port_scan, args.output, args.cve_db)
                        if basic_scanner.resolve(target_url):
                            basic_scanner.scan()
                        else:
                            print(f"[-] Skipping invalid subdomain: {target_url}")
                except Exception as e:
                    print(f"[-] An error occurred during wildcard scan for {domain}: {e}")
            else:
                # Standard single target from file
                target_url = utils.utils.normalize_url(domain)
                print(f"\n[*] Starting scan for: {target_url}")
                basic_scanner = scanner(target_url, args.full_port_scan, args.output, args.cve_db)
                if basic_scanner.resolve(target_url):
                    basic_scanner.scan()
    # Check if it's a wildcard scan
    elif '*' in args.target:
        try:
            # Robustly extract the root domain, removing any prefixes and the wildcard
            root_domain = args.target.replace('*.', '').lstrip('http://').lstrip('https://').strip('/')
            print(f"[*] Querying crt.sh for subdomains of: {root_domain}...")

            subdomain_finder = finder.finder()
            found_subdomains = subdomain_finder.find_subdomains(root_domain)

            if not found_subdomains:
                print(f"[!] No subdomains found for {root_domain}. Exiting.")
                return

            print(f"[+] Found {len(found_subdomains)} subdomains. Starting scans...")

            for subdomain in tqdm(found_subdomains, desc="Scanning subdomains"):
                target_url = utils.utils.normalize_url(subdomain)
                print(f"\n[*] Starting scan for discovered subdomain: {target_url}")

                # Create a new scanner instance for the subdomain, passing along all args
                # Using explicit keyword arguments to avoid potential issues
                basic_scanner = scanner(hostname=target_url, all_ports=args.full_port_scan, output_dir=args.output,
                                        cve_db_path=args.cve_db)
                if basic_scanner.resolve(target_url):
                    basic_scanner.scan()
                else:
                    print(f"[-] Skipping invalid subdomain: {target_url}")

        except Exception as e:
            print(f"[-] An error occurred during wildcard scan: {e}")

    else:
        # Standard single target scan
        print(f"[*] Starting single target scan for: {args.target}")
        # Using explicit keyword arguments to avoid potential issues
        scan = scanner(hostname=args.target, all_ports=args.full_port_scan, output_dir=args.output,
                       cve_db_path=args.cve_db)
        if scan.resolve(args.target):
            scan.scan()

    print("\n[+] All scans completed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Vulnerability Scanner")
    parser.add_argument("target", help="The target URL or a wildcard domain")
    parser.add_argument("--full-port-scan", action="store_true", help="Perform a full port scan on all 65535 ports")
    parser.add_argument("-o", "--output", default="scan_results", help="Output directory")
    parser.add_argument("--cve-db", default="nvdcve-1.1-2025.json", help="Path to the CVE database JSON file.")
    args = parser.parse_args()

    # Call the main function with parsed arguments
    main_from_main(args)
