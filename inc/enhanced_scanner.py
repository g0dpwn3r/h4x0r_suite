#!/usr/bin/env python3
"""
Enhanced Vulnerability Scanner with Directory Enumeration and Nuclei Integration
"""

import os
import subprocess
import json
import requests
from urllib.parse import urljoin, urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import argparse
from tqdm import tqdm
import socket

from cve_checker import cve_checker
from utils import utils
from vulnerability_checks import vulnerability_checks
from port_scanner import port_scanner
from report_generator import report_generator
from finder import finder


class EnhancedScanner:
    def __init__(self, target, output_dir="scan_results", threads=10, cve_db_path="nvdcve-1.1-2025.json"):
        self.target = target.rstrip('/')
        self.output_dir = output_dir
        self.threads = threads
        self.cve_db_path = cve_db_path
        self.cve_checker = cve_checker(cve_db_path)
        self.vuln_checker = vulnerability_checks(target, cve_db_path)
        self.port_scanner = port_scanner(target)
        self.report_generator = report_generator(output_dir)
        self.common_dirs = [
            'admin', 'administrator', 'wp-admin', 'wp-content', 'wp-includes',
            'login', 'dashboard', 'panel', 'control', 'cpanel', 'phpmyadmin',
            'backup', 'backups', 'old', 'test', 'dev', 'staging', 'api',
            'uploads', 'files', 'images', 'css', 'js', 'assets', 'static',
            'config', 'conf', 'configuration', 'settings', 'setup',
            'robots.txt', '.git', '.svn', '.hg', 'sitemap.xml', 'crossdomain.xml'
        ]

        self.results = {
            'target': target,
            'directories': [],
            'nuclei_results': {},
            'open_redirects': [],
            'cors_misconfigurations': [],
            'subdomain_takeover': [],
            'cve_results': {},
            'ports': []
        }

    def _resolve(self):
        """
        Resolves the hostname to an IP address to check if it's a valid target.
        """
        try:
            # Attempt to resolve the hostname.
            # This can fail for invalid domain names like an empty string.
            socket.gethostbyname(urlparse(self.target).netloc)
            return True
        except (socket.gaierror, socket.timeout, UnicodeError) as e:
            tqdm.write(f"[-] Invalid target '{self.target}': {e}")
            return False

    def enumerate_directories(self):
        """
        Enumerates common directories on the target and updates the results.
        """
        tqdm.write("[*] Starting Directory Enumeration...")
        found_dirs = []
        try:
            with ThreadPoolExecutor(max_workers=self.threads) as executor:
                futures = {executor.submit(self._check_dir, d): d for d in self.common_dirs}
                for future in tqdm(as_completed(futures), total=len(self.common_dirs), desc="Enumerating directories"):
                    if future.result():
                        found_dirs.append(future.result())
        except Exception as e:
            tqdm.write(f"[-] An error occurred during directory enumeration: {e}")

        self.results['directories'] = found_dirs
        tqdm.write("[+] Directory Enumeration completed.")
        return found_dirs

    def _check_dir(self, directory):
        url = urljoin(self.target, directory)
        try:
            response = requests.head(url, allow_redirects=True, timeout=5)
            if response.status_code == 200:
                return url
        except requests.exceptions.RequestException:
            pass
        return None

    def run_nuclei_scan(self):
        """
        Runs a Nuclei scan on the target using a subprocess.
        """
        tqdm.write("[*] Starting Nuclei Scan...")
        nuclei_templates_path = os.path.join(os.path.dirname(__file__), 'nuclei-templates')
        output_file = os.path.join(self.output_dir, f"{urlparse(self.target).netloc}_nuclei.json")

        command = [
            'nuclei',
            '-u', self.target,
            '-t', 'http,ssl',
            '-o', output_file,
            '-json',
            '-s', 'high,critical,medium',
            '-silent'
        ]

        try:
            process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            stdout, stderr = process.communicate(timeout=300)

            if process.returncode != 0:
                tqdm.write(f"[-] Nuclei scan failed with an error: {stderr}")
            else:
                if os.path.exists(output_file):
                    with open(output_file, 'r') as f:
                        nuclei_json_output = f.readlines()
                    self.results['nuclei_results'] = [json.loads(line) for line in nuclei_json_output]
                    tqdm.write("[+] Nuclei Scan completed successfully.")
        except FileNotFoundError:
            tqdm.write("[-] Error: Nuclei not found. Make sure it's installed and in your PATH.")
        except subprocess.TimeoutExpired:
            tqdm.write("[-] Error: Nuclei scan timed out.")
        except Exception as e:
            tqdm.write(f"[-] An unexpected error occurred during Nuclei scan: {e}")

    def run_full_scan(self):
        """
        Orchestrates all enhanced scan methods.
        """
        if not self._resolve():
            tqdm.write(f"[-] Skipping enhanced scan for {self.target} as it's not a valid target.")
            return

        tqdm.write(f"[*] Starting full enhanced scan for: {self.target}")

        # Run port scan
        for port in self.port_scanner.scan_ports():
            self.results['ports'].append(self.port_scanner.scan_port(port))

        # Run directory enumeration
        self.enumerate_directories()

        # Run web vulnerability checks
        self.results.update(self.vuln_checker.run_all_checks())

        # Run Nuclei scan
        self.run_nuclei_scan()

        # Generate the final report
        tqdm.write("[*] Generating enhanced report...")
        self.report_generator.save_results(self.target, self.results)
        tqdm.write("[+] Report generated successfully.")


def main_from_main(args):
    """
    Main entry point for enhanced_scanner.py when called from main.py.
    """
    parser = argparse.ArgumentParser(
        description="Enhanced vulnerability scanner for a single target, a list of targets from a file, or a wildcard domain.")
    parser.add_argument("target", help="The target URL or a wildcard domain")
    parser.add_argument("-o", "--output", default="scan_results", help="Output directory")
    parser.add_argument("-t", "--threads", type=int, default=10, help="Number of threads for directory enumeration")
    parser.add_argument("--dirs-only", action="store_true", help="Only run directory enumeration")
    parser.add_argument("--nuclei-only", action="store_true", help="Only run nuclei scan")
    parser.add_argument("--cve-db", default="nvdcve-1.1-2025.json", help="Path to the CVE database JSON file.")
    args = parser.parse_args(args)
    # Check if the target is a file
    if os.path.isfile(args.target):
        print(f"[*] Starting batch enhanced scan from file: {args.target}")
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

                    subdomain_finder = finder()
                    found_subdomains = subdomain_finder.find_subdomains(root_domain)

                    if not found_subdomains:
                        print(f"[!] No subdomains found for {root_domain}. Skipping.")
                        continue

                    print(f"[+] Found {len(found_subdomains)} subdomains. Starting scans...")

                    for subdomain in tqdm(found_subdomains, desc="Scanning subdomains"):
                        target_url = utils.utils.normalize_url(subdomain)
                        print(f"\n[*] Starting scan for discovered subdomain: {target_url}")
                        enhanced_scanner = EnhancedScanner(target_url, args.output, args.threads, args.cve_db)
                        if args.dirs_only:
                            enhanced_scanner.enumerate_directories()
                        elif args.nuclei_only:
                            enhanced_scanner.run_nuclei_scan()
                        else:
                            enhanced_scanner.run_full_scan()
                except Exception as e:
                    print(f"[-] An error occurred during wildcard scan for {domain}: {e}")
            else:
                # Standard single target from file
                target_url = utils().normalize_url(domain)
                print(f"\n[*] Starting scan for: {target_url}")
                enhanced_scanner = EnhancedScanner(target_url, args.output, args.threads, args.cve_db)
                if args.dirs_only:
                    enhanced_scanner.enumerate_directories()
                elif args.nuclei_only:
                    enhanced_scanner.run_nuclei_scan()
                else:
                    enhanced_scanner.run_full_scan()
    # Check if it's a wildcard scan
    elif '*' in args.target:
        try:
            # Robustly extract the root domain, removing any prefixes and the wildcard
            root_domain = args.target.replace('*.', '').lstrip('http://').lstrip('https://').strip('/')
            print(f"[*] Querying crt.sh for subdomains of: {root_domain}...")

            subdomain_finder = finder()
            found_subdomains = subdomain_finder.find_subdomains(root_domain)

            if not found_subdomains:
                print(f"[!] No subdomains found for {root_domain}. Exiting.")
                return

            print(f"[+] Found {len(found_subdomains)} subdomains. Starting scans...")

            for subdomain in tqdm(found_subdomains, desc="Scanning subdomains"):
                target_url = utils.utils.normalize_url(subdomain)
                print(f"\n[*] Starting scan for discovered subdomain: {target_url}")

                # Create a new scanner instance for the subdomain, passing along all args
                enhanced_scanner = EnhancedScanner(target_url, args.output, args.threads, args.cve_db)
                if args.dirs_only:
                    enhanced_scanner.enumerate_directories()
                elif args.nuclei_only:
                    enhanced_scanner.run_nuclei_scan()
                else:
                    enhanced_scanner.run_full_scan()

        except Exception as e:
            print(f"[-] An error occurred during wildcard scan: {e}")
    else:
        # Standard single target scan
        print(f"[*] Starting single target scan for: {args.target}")
        enhanced_scanner = EnhancedScanner(args.target, args.output, args.threads, args.cve_db)
        if args.dirs_only:
            enhanced_scanner.enumerate_directories()
        elif args.nuclei_only:
            enhanced_scanner.run_nuclei_scan()
        else:
            enhanced_scanner.run_full_scan()

    print("\n[+] All enhanced scans completed.")


def main():
    """Main entry point for command-line execution."""
    parser = argparse.ArgumentParser(
        description="Enhanced vulnerability scanner for a single target, a list of targets from a file, or a wildcard domain.")
    parser.add_argument("target", help="The target URL or a wildcard domain")
    parser.add_argument("-o", "--output", default="scan_results", help="Output directory")
    parser.add_argument("-t", "--threads", type=int, default=10, help="Number of threads for directory enumeration")
    parser.add_argument("--dirs-only", action="store_true", help="Only run directory enumeration")
    parser.add_argument("--nuclei-only", action="store_true", help="Only run nuclei scan")
    parser.add_argument("--cve-db", default="nvdcve-1.1-2025.json", help="Path to the CVE database JSON file.")
    args = parser.parse_args()
    main_from_main(args)


if __name__ == "__main__":
    main()
