# inc/scanner.py (Main Orchestrator)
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
            'robots.txt', 'sitemap.xml', '.htaccess', '.env', 'web.config'
        ]

        # Initialize sub-components
        self.port_scanner = port_scanner.port_scanner(self.hostname, all_ports)
        self.vuln_checker = vulnerability_checks.vulnerability_checks(self.hostname)
        self.cve_checker = cve_checker.cve_checker(cve_db_path)
        self.report_generator = report_generator.report_generator(output_dir)

    def resolve(self, host: str) -> bool:
        """
        Resolves a hostname.
        """
        try:
            host = utils.utils.sanitize_domain(host)
            self.hostname = utils.utils.normalize_url(host)
            if not utils.utils.resolve_hostname(host):
                tqdm.write(
                    f"[-] Invalid or unresolvable target hostname: {self.hostname}. Skipping scan for this target.")
                return False
            return True
        except Exception as e:
            tqdm.write(f"[-] Error resolving {host}: {e}")
            return False

    def scan(self):
        """
        Orchestrates the full scan process.
        """
        tqdm.write(f"\n[*] Starting full scan for {self.hostname}")
        self.results['timestamp'] = utils.utils.get_current_time()

        # Step 1: Detect technologies
        tqdm.write("[*] Step 1: Detecting technologies...")
        self.results['detected_technologies'] = self.vuln_checker.detect_technologies()

        # Step 2: Port Scan
        tqdm.write("[*] Step 2: Running port scan...")
        self.results['open_ports'] = self.port_scanner.scan_ports()
        tqdm.write(f"[+] Open ports found: {self.results.get('open_ports')}")

        # Step 3: CVE Lookup
        tqdm.write("[*] Step 3: Checking for CVE vulnerabilities...")
        self.results['cve_vulnerabilities'] = self.cve_checker.check_cves(
            self.hostname, self.results['detected_technologies']
        )
        tqdm.write(f"[+] Found {len(self.results['cve_vulnerabilities'])} CVE vulnerabilities.")

        # Step 4: Common Web Vulnerabilities & Security Headers
        tqdm.write("[*] Step 4: Checking for common web vulnerabilities...")
        self.results['common_vulnerabilities'] = self.vuln_checker.run_all_checks()
        tqdm.write("[+] Common vulnerability checks completed.")

        # Step 5: Directory Enumeration
        tqdm.write("[*] Step 5: Starting directory enumeration...")
        self.results['directories'] = self.enumerate_directories()
        tqdm.write(f"[+] Found {len(self.results['directories'])} directories/files.")

        # Step 6: Save results
        tqdm.write("[*] Step 6: Generating report...")
        self.report_generator.save_results(self.hostname, self.results)
        tqdm.write(f"[+] Scan report saved for {self.hostname}")

    def enumerate_directories(self):
        """Enumerate web directories and files"""
        tqdm.write(f"[*] Starting directory enumeration for {self.hostname}")
        found_dirs = []

        def check_directory(directory):
            url = urljoin(self.hostname, directory)
            try:
                response = requests.get(url, timeout=10, allow_redirects=False)
                if response.status_code in [200, 301, 302, 403]:
                    return {'url': url, 'status_code': response.status_code}
            except requests.RequestException:
                pass
            return None

        with ThreadPoolExecutor(max_workers=50) as executor:
            future_to_dir = {executor.submit(check_directory, d): d for d in self.common_dirs}
            for future in tqdm(as_completed(future_to_dir), total=len(self.common_dirs), desc="Checking directories"):
                result = future.result()
                if result:
                    found_dirs.append(result)
        return found_dirs


def batch_scan(targets: List[str], full_port_scan: bool, output_dir: str, cve_db_path: str, threads: int):
    """
    Performs a batch scan on a list of targets using a thread pool.
    """
    tqdm.write(f"\n[*] Starting batch scan on {len(targets)} targets with {threads} threads...")

    scan_results = {}

    def scan_target(target):
        """Worker function to scan a single target."""
        try:
            # Create a new scanner instance for each target to avoid state issues
            s = scanner(hostname=target, all_ports=full_port_scan, output_dir=output_dir, cve_db_path=cve_db_path)
            # Validate hostname before starting the scan
            if s.resolve(target):
                s.scan()
                return target, s.results
            else:
                return target, {"error": "Invalid or unresolvable target"}
        except Exception as e:
            tqdm.write(f"[-] An error occurred while scanning {target}: {e}")
            return target, {"error": str(e)}

    with ThreadPoolExecutor(max_workers=threads) as executor:
        future_to_target = {executor.submit(scan_target, target): target for target in targets}
        for future in tqdm(as_completed(future_to_target), total=len(targets), desc="Batch Scanning"):
            target, results = future.result()
            scan_results[target] = results

    return scan_results


def main():
    parser = argparse.ArgumentParser(description="Vulnerability Scanner and Orchestrator")
    parser.add_argument("target", nargs='?', default=None,
                        help="The target URL or wildcard domain to scan (e.g., example.com or *.example.com)")
    parser.add_argument("-f", "--file", help="File containing a list of targets (one per line) for batch scanning.")
    parser.add_argument("-o", "--output", default="scan_results", help="Output directory for scan results")
    parser.add_argument("-t", "--threads", type=int, default=10,
                        help="Number of threads for batch scanning (only with -f)")
    parser.add_argument("--full-port-scan", action="store_true", help="Perform a full port scan (1-65535)")
    parser.add_argument("--cve-db", default="nvdcve-1.1-2025.json", help="Path to CVE database JSON file")

    args = parser.parse_args()

    if args.file:
        # Run batch scan
        tqdm.write(f"[*] Reading targets from {args.file}...")
        try:
            with open(args.file, 'r') as f:
                targets = [line.strip() for line in f.readlines() if line.strip()]
            if not targets:
                tqdm.write("[-] The specified file is empty. Exiting.")
                return

            # The batch_scan function will handle all scanning
            batch_scan(targets, args.full_port_scan, args.output, args.cve_db, args.threads)

        except FileNotFoundError:
            tqdm.write(f"[-] Error: Target file '{args.file}' not found.")
        except Exception as e:
            tqdm.write(f"[-] An error occurred during batch scan: {e}")

    elif args.target:
        # Determine if the target is a wildcard
        if utils.utils.is_wildcard(args.target):
            print(f"[*] Detected wildcard target: {args.target}. Starting subdomain discovery...")

            # Remove the wildcard prefix for the finder tool
            domain_to_find = args.target.lstrip('*.').lstrip('http://').lstrip('https://').strip('/')

            try:
                subdomain_finder = finder.finder()
                found_subdomains = subdomain_finder.find_subdomains(domain_to_find)

                if not found_subdomains:
                    print(f"[!] No subdomains found for {args.target}. Exiting.")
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
    else:
        parser.print_help()


if __name__ == "__main__":
    main()