#!/usr/bin/env python3
"""
Enhanced Vulnerability Scanner with Directory Enumeration and Nuclei Integration
"""

import os
import sys
import subprocess
import threading
import time
import json
import requests
from urllib.parse import urljoin, urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import argparse
from tqdm import tqdm

from cve_checker import cvs_checker
from utils import utils
from vulnerability_checks import vulnerability_checks
from port_scanner import port_scanner
from report_generator import report_generator
from finder import finder
from webvulnerabilityscanner import WebVulnerabilityScanner


class EnhancedScanner:
    def __init__(self, target, output_dir="scan_results", threads=10, cve_db_path="nvdcve-1.1-2025.json"):
        self.target = target.rstrip('/')
        self.output_dir = output_dir
        self.threads = threads
        self.cve_checker = cvs_checker(cve_db_path)
        self.vuln_checker = vulnerability_checks(target)
        self.port_scanner = port_scanner(target)
        self.report_generator = report_generator(output_dir)
        self.web_vuln_scanner = WebVulnerabilityScanner(self.target)  # NEW: Initialize web vuln scanner

        self.results = {
            'target': target,
            'directories': [],
            'nuclei_results': [],
            'subdirectories': [],
            'cve_vulnerabilities': [],
            'detected_technologies': [],
            'open_ports': [],
            'xss_vulnerabilities': [],
            'sql_injection_vulnerabilities': [],
            'common_vulnerabilities': [],
            'security_headers': {},
            'timestamp': time.strftime('%Y-%m-%d %H:%M:%S')
        }

        # Common web directories to check
        self.common_dirs = [
            'admin', 'administrator', 'wp-admin', 'wp-content', 'wp-includes',
            'login', 'dashboard', 'panel', 'control', 'cpanel', 'phpmyadmin',
            'backup', 'backups', 'old', 'test', 'dev', 'staging', 'api',
            'uploads', 'files', 'images', 'css', 'js', 'assets', 'static',
            'config', 'conf', 'configuration', 'settings', 'setup',
            'install', 'installation', 'installer', 'upgrade', 'update',
            'tmp', 'temp', 'cache', 'logs', 'log', 'debug', 'error',
            'robots.txt', 'sitemap.xml', '.htaccess', '.env', 'web.config',
            'phpinfo.php', 'info.php', 'test.php', 'readme.txt', 'changelog.txt'
        ]

        # Ensure output directory exists
        os.makedirs(output_dir, exist_ok=True)

    def check_directory(self, directory):
        """Check if a directory/file exists on the target"""
        url = urljoin(self.target, directory)
        try:
            response = requests.get(url, timeout=10, allow_redirects=False)
            if response.status_code in [200, 301, 302, 403]:
                return {
                    'url': url,
                    'status_code': response.status_code,
                    'size': len(response.content),
                    'directory': directory
                }
        except requests.RequestException:
            pass
        return None

    def enumerate_directories(self):
        """Enumerate web directories using threading"""
        print(f"[*] Starting directory enumeration on {self.target}")
        found_dirs = []
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            future_to_dir = {executor.submit(self.check_directory, directory): directory for directory in
                             self.common_dirs}
            for future in tqdm(as_completed(future_to_dir), total=len(self.common_dirs), desc="Checking directories"):
                result = future.result()
                if result:
                    found_dirs.append(result)
                    print(f"[+] Found: {result['url']} (Status: {result['status_code']})")
        self.results['directories'] = found_dirs

    def detect_technologies(self):
        """Detect technologies using whatweb (assumes it's installed and in PATH)"""
        print(f"[*] Detecting technologies on {self.target}...")
        try:
            command = ['whatweb', '--no-error', self.target]
            result = subprocess.run(command, capture_output=True, text=True, timeout=30)
            if result.returncode == 0:
                # The output format can vary, so we'll do a simple line-by-line parse
                technologies = []
                # Simple regex to find technology names
                tech_regex = re.compile(r'\[([^\]]+)\]')
                for line in result.stdout.splitlines():
                    match = tech_regex.search(line)
                    if match:
                        technologies.append(match.group(1).strip())
                self.results['detected_technologies'] = list(set(technologies))
                print(f"[+] Technologies detected: {self.results['detected_technologies']}")
            else:
                print(f"[-] WhatWeb failed: {result.stderr.strip()}")
        except FileNotFoundError:
            print("[-] WhatWeb not found. Skipping technology detection.")
        except subprocess.TimeoutExpired:
            print("[-] WhatWeb process timed out.")
        except Exception as e:
            print(f"[-] An error occurred during WhatWeb scan: {e}")

    def check_for_cves(self):
        """Check for CVE vulnerabilities based on detected technologies"""
        print("[*] Checking for CVE vulnerabilities...")
        cves_found = []
        # Use detected technologies to narrow down the search
        for tech in self.results.get('detected_technologies', []):
            cves_found.extend(self.cve_checker.check_for_cves(tech))

        # Deduplicate and add to results
        unique_cves = {cve['cve_id']: cve for cve in cves_found}.values()
        self.results['cve_vulnerabilities'] = list(unique_cves)
        print(f"[+] Found {len(self.results['cve_vulnerabilities'])} CVEs.")

    def run_nuclei_scan(self):
        """Run a Nuclei scan on the target"""
        print(f"[*] Running Nuclei scan on {self.target}...")
        try:
            # Use -silent and -json to get machine-readable output
            command = ['nuclei', '-target', self.target, '-silent', '-json', '-o', 'nuclei_results.json']
            process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            stdout, stderr = process.communicate()

            if process.returncode == 0:
                print("[+] Nuclei scan completed successfully.")
                self.results['nuclei_results'] = []
                for line in stdout.strip().split('\n'):
                    try:
                        self.results['nuclei_results'].append(json.loads(line))
                    except json.JSONDecodeError:
                        print(f"[-] Failed to decode JSON from Nuclei output line: {line}")

                print(f"[+] Found {len(self.results['nuclei_results'])} Nuclei vulnerabilities.")
            else:
                print(f"[-] Nuclei scan failed with error: {stderr}")
        except FileNotFoundError:
            print("[-] Nuclei not found. Skipping Nuclei scan.")
        except Exception as e:
            print(f"[-] An error occurred during Nuclei scan: {e}")

    def save_results(self):
        """Save the final results to a file"""
        self.report_generator.save_results(self.target, self.results)
        print(f"[+] Reports saved in directory: {self.output_dir}")

    def run_full_scan(self):
        """Run a comprehensive scan incorporating all steps"""
        print(f"[*] Starting full enhanced scan on {self.target}...")

        # Step 1: Detect technologies
        print("[*] Step 1: Detecting technologies")
        self.detect_technologies()

        # Step 2: Check for CVEs
        print("[*] Step 2: Checking for CVEs based on detected technologies")
        self.check_for_cves()

        # Step 3: Run Nuclei
        print("[*] Step 3: Running Nuclei vulnerability scanning")
        self.run_nuclei_scan()

        # Step 4: Run web vulnerability checks (NEW STEP)
        print("[*] Step 4: Running OWASP Top 10 checks...")
        web_vuln_results = self.web_vuln_scanner.run_all_checks()
        self.results.update(web_vuln_results)

        # Step 5: Enumerate directories
        print("[*] Step 5: Enumerating directories")
        self.enumerate_directories()

        # Step 6: Save results
        print("[*] Step 6: Generating reports")
        self.save_results()

        print(f"[+] Enhanced scan completed for {self.target}")


def main():
    parser = argparse.ArgumentParser(description="Enhanced Vulnerability Scanner with Directory Enumeration and Nuclei")
    parser.add_argument("target", help="Target URL or wildcard domain to scan")
    parser.add_argument("-o", "--output", default="scan_results", help="Output directory")
    parser.add_argument("-t", "--threads", type=int, default=10, help="Number of threads for directory enumeration")
    parser.add_argument("--dirs-only", action="store_true", help="Only perform directory enumeration")
    parser.add_argument("--nuclei-only", action="store_true", help="Only perform Nuclei scan")
    parser.add_argument("--cve-db", default="nvdcve-1.1-2025.json", help="Path to CVE database JSON file")

    args = parser.parse_args()

    # Check for wildcard and process accordingly
    if utils.utils.is_wildcard(args.target):
        print(f"[*] Detected wildcard target: {args.target}. Starting subdomain discovery...")

        domain_to_find = args.target.lstrip('*.').lstrip('http://').lstrip('https://').strip('/')

        try:
            subdomain_finder = finder()
            found_subdomains = subdomain_finder.find_subdomains(domain_to_find)

            if not found_subdomains:
                print(f"[!] No subdomains found for {args.target}. Exiting.")
                return

            print(f"[+] Found {len(found_subdomains)} subdomains. Starting enhanced scans...")

            for subdomain in tqdm(found_subdomains, desc="Scanning subdomains"):
                target_url = utils.utils.normalize_url(subdomain)
                print(f"\n[*] Starting enhanced scan for discovered subdomain: {target_url}")

                # Create a new scanner instance for the subdomain, passing along all args
                scanner = EnhancedScanner(target_url, args.output, args.threads, args.cve_db)
                if args.dirs_only:
                    scanner.enumerate_directories()
                elif args.nuclei_only:
                    scanner.run_nuclei_scan()
                else:
                    scanner.run_full_scan()

        except Exception as e:
            print(f"[-] An error occurred during wildcard scan: {e}")

    else:
        # Standard single target scan
        print(f"[*] Starting single target scan for: {args.target}")
        scanner = EnhancedScanner(args.target, args.output, args.threads, args.cve_db)
        if args.dirs_only:
            scanner.enumerate_directories()
        elif args.nuclei_only:
            scanner.run_nuclei_scan()
        else:
            scanner.run_full_scan()


if __name__ == "__main__":
    main()