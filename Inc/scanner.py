# inc/scanner.py (Main Orchestrator)
from typing import Any
import argparse
import os
import re
from urllib.parse import urlparse, urljoin
from tqdm import tqdm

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

        # Initialize sub-components
        self.port_scanner = port_scanner.port_scanner(self.hostname, all_ports)
        self.vuln_checker = vulnerability_checks.vulnerability_checks(self.hostname)
        self.cve_checker = cve_checker.cvs_checker(cve_db_path)
        self.report_generator = report_generator.report_generator(output_dir)

        # Initial hostname validation: This uses Utils.resolve_hostname
        parsed_url = urlparse(self.hostname)
        host_to_check = parsed_url.hostname if parsed_url.hostname else self.hostname
        if not utils.utils.resolve_hostname(host_to_check):
            tqdm.write(f"[-] Invalid or unresolvable target hostname: {self.hostname}. Skipping scan for this target.")
            self.is_valid_target = False

        if utils.utils.subdomains:
            for subdomain in tqdm(utils.utils.subdomains, desc="Scanning subdomains"):
                if utils.utils.resolve_hostname(subdomain):
                    self.hostname = utils.utils.normalize_url(subdomain)
                    self.scan()

    def resolve(self, host: str) -> bool:
        """
        Resolves a hostname, handling wildcards and recursively scanning subdomains.
        This is where the logic for unresolvable hosts leading to subdomain scans is.
        """
        try:
            if utils.utils.is_wildcard(host):
                wildcard_targets = set()
                f = finder()  # Use the assumed finder class
                base = utils.utils.sanitize_domain(host)
                wildcard_targets.add(base)
                for domain in tqdm(wildcard_targets, desc="Checking wildcard targets"):
                    subs = f.find_subdomains(domain)
                    if subs:
                        for sub in tqdm(subs, desc="Checking subdomains"):
                            # Create a new scanner instance for each subdomain
                            # Pass the same all_ports, output_dir, cve_db_path to the sub-scanner
                            sub_scanner = vulnerability_checks.vulnerability_checks(
                                sub, self.port_scanner.all_ports, self.output_dir, self.cve_checker.cve_db_path
                            )
                            tqdm.write(f"[*] Checking subdomain: {sub_scanner.hostname}")
                            # The initial validation in sub_scanner's __init__ will use Utils.resolve_hostname
                            if sub_scanner.is_valid_target:
                                tqdm.write(f"[*] Subdomain found: {sub_scanner.hostname} scanning target")
                                sub_scanner.scan()  # Recursively call scan for each subdomain
                            else:
                                tqdm.write(f"[-] Skipping unresolvable subdomain: {sub_scanner.hostname}")
                        return True  # Indicate that subdomains were processed
                    else:
                        tqdm.write(f"[-] No subdomains found for wildcard target: {domain}")
                        return False
            else:
                host = utils.utils.sanitize_domain(host)
                self.hostname = utils.utils.normalize_url(host)  # Update self.hostname to the sanitized one
                # This call to Utils.resolve_hostname is the simple check
                return utils.utils.resolve_hostname(host)
        except Exception as e:  # Catch broader exceptions for resolution issues
            tqdm.write(f"[-] Error resolving {host}: {e}")
            return False

    def scan(self):
        """Orchestrates the full vulnerability scan."""
        if not self.is_valid_target:
            return

        tqdm.write(f"\n--- Starting scan for {self.hostname} ---")
        self.results['target'] = self.hostname
        self.results['timestamp'] = utils.utils.get_current_time()


        # Step 1: Port Scanning
        self.port_scanner.hostname = self.hostname
        self.results['open_ports'] = self.port_scanner.scan_ports()

        # Step 2: XSS Scan
        self.vuln_checker.hostname = self.hostname
        self.results['xss_scan'] = self.vuln_checker.scan_xss()

        # Step 3: SQL Injection Scan
        self.results['sql_injection_scan'] = self.vuln_checker.scan_sql_injection()

        # Step 4: Common Vulnerabilities (Admin panels, sensitive files, missing security.txt)
        self.results['common_vulnerabilities'] = self.vuln_checker.check_common_vulnerabilities()

        # Step 5: Security Headers Analysis (now includes HTTP OPTIONS)
        self.results['security_headers'] = self.vuln_checker.check_headers()

        # Step 6: DNS Records Check
        self.results['dns_records'] = self.cve_checker.check_dns_records(
            urlparse(self.hostname).hostname or self.hostname)

        # Step 7: Technology Detection and CVE/EOL Checks
        detected_techs = set()

        # Get the main page content for further analysis
        main_page_response = utils.utils.perform_http_request(self.hostname)
        main_page_text = main_page_response.text if main_page_response else ""

        # Detect technologies from HTTP Headers
        if main_page_response:
            server_header = main_page_response.headers.get("Server", "")
            if server_header:
                detected_techs.add(server_header.strip())
            powered_by = main_page_response.headers.get("X-Powered-By", "")
            if powered_by:
                detected_techs.add(powered_by.strip())

            # HTML content analysis for WordPress, Joomla, etc.
            html_content = main_page_text.lower()
            if "wp-content" in html_content or "wordpress" in html_content:
                match = re.search(r"wordpress (\d+\.\d+(\.\d+)?)", html_content)
                version = match.group(1) if match else "*"
                detected_techs.add(f"WordPress {version}")
            if "joomla" in html_content:
                match = re.search(r"joomla!?\s*v?(\d+\.\d+(\.\d+)?)", html_content)
                version = match.group(1) if match else "*"
                detected_techs.add(f"Joomla {version}")

        # Detect PHP version from /phpinfo.php
        phpinfo_response = utils.utils.perform_http_request(urljoin(self.hostname, "/phpinfo.php"))
        if phpinfo_response and "phpinfo()" in phpinfo_response.text.lower():
            match = re.search(r"PHP Version (\d+\.\d+\.\d+)", phpinfo_response.text)
            if match:
                detected_techs.add(f"PHP {match.group(1)}")

        # Detect technologies from error pages
        error_page_response = utils.utils.perform_http_request(urljoin(self.hostname, "/this-page-should-not-exist"))
        if error_page_response and error_page_response.status_code in (404, 500):
            error_page_text = error_page_response.text.lower()
            if "apache" in error_page_text:
                match = re.search(r"apache\s+(\d+\.\d+\.\d+)", error_page_text)
                if match: detected_techs.add(f"Apache {match.group(1)}")
            if "nginx" in error_page_text:
                match = re.search(r"nginx\s+(\d+\.\d+\.\d+)", error_page_text)
                if match: detected_techs.add(f"nginx {match.group(1)}")
            if "php" in error_page_text:
                match = re.search(r"php\s+(\d+\.\d+\.\d+)", error_page_text)
                if match: detected_techs.add(f"PHP {match.group(1)}")

        cve_results = self.cve_checker.check_cves_for_techs(detected_techs, self.results['open_ports'], self.hostname)
        self.results['cve_vulnerabilities'] = cve_results["cve_vulnerabilities"]
        self.results['eol_warnings'] = cve_results["eol_warnings"]
        self.results['exposed_services'] = cve_results["exposed_services"]
        self.results['detected_technologies'] = cve_results["detected_technologies"]

        # Step 8: File Upload Form Detection
        if main_page_text:
            self.results['file_upload_forms'] = self.vuln_checker._check_file_upload_forms(main_page_text)
        else:
            self.results['file_upload_forms'] = []
            tqdm.write("[-] Could not retrieve main page content to check for file upload forms.")

        # Step 9: Email Address Exposure
        if main_page_text:
            self.results['email_exposure'] = self.vuln_checker._check_email_exposure(main_page_text)
        else:
            self.results['email_exposure'] = []
            tqdm.write("[-] Could not retrieve main page content to check for email exposure.")

        self.report_generator.save_results(self.hostname, self.results)
        tqdm.write(f"--- Scan for {self.hostname} completed ---")
        return self.results


# Main execution logic
if __name__ == '__main__':
    parser = argparse.ArgumentParser(description="Web Vulnerability Scanner")
    parser.add_argument("target", nargs='?', help="The target hostname or URL to scan.")
    parser.add_argument("-f", "--file", help="Path to a file containing a list of target URLs to scan.")
    parser.add_argument("--full-port-scan", action="store_true", help="Perform a full port scan (1-65535).")
    parser.add_argument("-o", "--output", default="scan_results",
                        help="Output directory for scan results (default: scan_results).")
    parser.add_argument("-r", "--resume", action="store_true",
                        help="Resume scan from where it left off (skips already existing result files).")
    parser.add_argument("--cve-db", default="nvdcve-1.1-2025.json", help="Path to the gzipped CVE database JSON file.")

    args = parser.parse_args()

    if not args.target and not args.file:
        parser.print_help()
        print("\nError: Please provide either a target URL or a file containing target URLs.")
        exit(1)

    if args.file:
        if not os.path.exists(args.file):
            print(f"[-] Error: Target file '{args.file}' not found.")
            exit(1)

        with open(args.file, 'r', encoding="utf-8", errors="ignore") as f:
            targets = [line.strip() for line in f if line.strip()]

        if not targets:
            print(f"[-] No targets found in file '{args.file}'.")
            exit(1)

        print(f"[*] Scanning {len(targets)} targets from '{args.file}'...")
        for i, target_url_from_file in enumerate(tqdm(targets, desc="Overall File Scan Progress", unit="target")):
            tqdm.write(f"\n--- Processing target {i + 1}/{len(targets)}: {target_url_from_file} ---\n")

            # Instantiate scanner for each target in file
            scan = scanner(target_url_from_file, args.full_port_scan, args.output, args.cve_db)

            # The resolve method of the scanner handles wildcard/subdomain resolution
            # and recursive scanning of those subdomains.
            # It also internally uses Utils.resolve_hostname for basic resolution.
            if not scan.resolve(target_url_from_file):
                tqdm.write(f"[-] Skipping unresolvable target from file: {target_url_from_file}")
                continue

            # Check for resume
            parsed = urlparse(target_url_from_file)
            netloc = parsed.netloc or parsed.path
            safe_name = re.sub(r'[^a-zA-Z0-9_.-]', '_', netloc)
            safe_name = safe_name[:200] if len(safe_name) > 200 else safe_name
            result_path = os.path.join(args.output, f"scan_results_{safe_name}.json")

            if args.resume and os.path.exists(result_path):
                tqdm.write(f"[>] Skipping {target_url_from_file}, already scanned (result file exists).")
                continue

            scan.scan()
    else:
        # Scan a single target
        scan = scanner(args.target, args.full_port_scan, args.output, args.cve_db)
        # For a single target, resolve it first. If it's a wildcard, it will trigger recursive scans.
        if scan.resolve(args.target):
            # If resolve returns True, it means either the target was resolved directly,
            # or it was a wildcard and its subdomains were handled recursively.
            # For a non-wildcard, we proceed with the scan.
            # For a wildcard, the recursive calls already initiated scans, so this might be redundant.
            # A more robust way might be to have scanner.resolve() return the list of targets to scan,
            # or for it to be solely responsible for initiating all scans for a given input.
            # For now, let's keep it simple: if it's a direct target, scan it.
            if not utils.utils.is_wildcard(args.target):
                scan.scan()
        else:
            tqdm.write(f"[-] Failed to resolve or scan target: {args.target}")

