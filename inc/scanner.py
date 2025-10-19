#!/usr/bin/env python3
# inc/scanner.py (Main Orchestrator)
import argparse
import os
from urllib.parse import urlparse, urljoin
from tqdm import tqdm
import json
import socket

"""
Basic Vulnerability Scanner for H4x0r Suite.
Performs port scanning, technology detection, and basic vulnerability checks.
"""

import os
from urllib.parse import urlparse
from tqdm import tqdm
import json
import socket

# Local imports
from .utils import Utils
import vulnerability_checks
import port_scanner
import cve_checker
import report_generator
import finder
import config


class BasicScanner:
    """
    Basic vulnerability scanner that performs port scanning,
    technology detection, and vulnerability checks.
    """

    def __init__(self, hostname: str, all_ports: bool = False,
                 output_dir: str = None, cve_db_path: str = None,
                 crawl_website: bool = False, max_pages: int = 100,
                 max_depth: int = 3, crawl_threads: int = 10):
        """
        Initialize the basic scanner.

        Args:
            hostname (str): Target hostname or URL
            all_ports (bool): Whether to scan all 65535 ports
            output_dir (str): Output directory for results
            cve_db_path (str): Path to CVE database
            crawl_website (bool): Whether to crawl the website for multiple pages
            max_pages (int): Maximum number of pages to crawl
            max_depth (int): Maximum crawl depth
            crawl_threads (int): Number of threads for crawling
        """
        self.hostname = Utils.normalize_url(hostname)
        self.output_dir = output_dir or config.Config.DEFAULT_OUTPUT_DIR
        self.results = {}
        self.is_valid_target = True
        self.all_ports = all_ports
        self.cve_db_path = cve_db_path or config.Config.CVE_DB_PATH
        self.crawl_website = crawl_website
        self.max_pages = max_pages or config.Config.DEFAULT_CRAWL_MAX_PAGES
        self.max_depth = max_depth or config.Config.DEFAULT_CRAWL_MAX_DEPTH
        self.crawl_threads = crawl_threads or config.Config.DEFAULT_CRAWL_THREADS

    def _get_target_ip(self) -> str:
        """
        Resolves the target hostname to an IP address.

        Returns:
            str: IP address or None if resolution fails
        """
        try:
            target_netloc = urlparse(self.hostname).netloc
            ip = socket.gethostbyname(target_netloc)
            self.results['ip_address'] = ip
            return ip
        except (socket.gaierror, socket.timeout, UnicodeError) as e:
            tqdm.write(f"[-] Invalid target '{self.hostname}': {e}")
            self.is_valid_target = False
            return None

    def _save_to_file(self) -> None:
        """
        Saves the scan results to a JSON file.
        """
        if not os.path.exists(self.output_dir):
            os.makedirs(self.output_dir)

        filename = os.path.join(self.output_dir, f"{urlparse(self.hostname).netloc}_scan.json")
        with open(filename, 'w', encoding=config.Config.FILE_ENCODING) as f:
            json.dump(self.results, f, indent=4)
        tqdm.write(f"[+] Results saved to {filename}")

    def initialize_and_scan(self) -> None:
        """
        Initializes the scanner by resolving the hostname and then runs the scan if valid.
        """
        if not self._get_target_ip():
            return

        self.scan()

    def scan(self) -> None:
        """
        Conducts a full vulnerability scan on the target.
        """
        if not self.is_valid_target:
            tqdm.write(f"[-] Skipping scan for invalid target: {self.hostname}")
            return

        tqdm.write(f"[*] Starting full scan for: {self.hostname}")

        # Initialize and run modules
        port_scanner_instance = port_scanner.PortScanner(self.hostname, self.all_ports)
        cve_checker_instance = cve_checker.CVEChecker(self.cve_db_path)
        report_generator_instance = report_generator.ReportGenerator(self.output_dir)

        # Web crawling if enabled
        urls_to_scan = [self.hostname]
        if self.crawl_website:
            tqdm.write("[*] Starting web crawling...")
            from crawler import WebCrawler
            crawler = WebCrawler(self.hostname, self.max_pages, self.max_depth, self.crawl_threads)
            discovered_urls = crawler.crawl()
            urls_to_scan = discovered_urls
            self.results['crawled_urls'] = discovered_urls
            tqdm.write(f"[+] Crawled {len(discovered_urls)} URLs")

        # Initialize vulnerability checker with URLs
        vuln_checker_instance = vulnerability_checks.VulnerabilityChecks(self.hostname, self.cve_db_path, urls_to_scan)

        # Port scan
        self.results['ports'] = port_scanner_instance.scan_ports()

        # Technology detection
        self.results['technologies'] = vuln_checker_instance.detect_technologies()

        # Vulnerability checks
        self.results.update(vuln_checker_instance.run_all_checks())

        # CVE checking for detected technologies
        for tech in self.results.get('technologies', []):
            cve_results = cve_checker_instance.check_cves(self.hostname, tech)
            if cve_results:
                self.results['cve_results'] = cve_results
                break

        # Report generation
        report_generator_instance.save_results(self.hostname, self.results)

        tqdm.write("[+] Scan completed.")
        self._save_to_file()


def main_from_main(args):
    """
    Main entry point for scanner.py when called from main.py.

    Args:
        args: List of command line arguments
    """
    parser = argparse.ArgumentParser(description="Vulnerability Scanner")
    parser.add_argument("target", help="The target URL or a wildcard domain")
    parser.add_argument("--full-port-scan", action="store_true", help="Perform a full port scan on all 65535 ports")
    parser.add_argument("-o", "--output", default=config.Config.DEFAULT_OUTPUT_DIR, help="Output directory")
    parser.add_argument("--cve-db", default=config.Config.CVE_DB_PATH, help="Path to the CVE database JSON file.")
    parser.add_argument("--crawl", action="store_true", help="Crawl the website to discover multiple pages")
    parser.add_argument("--max-pages", type=int, default=100, help="Maximum number of pages to crawl")
    parser.add_argument("--max-depth", type=int, default=3, help="Maximum crawl depth")
    parser.add_argument("--crawl-threads", type=int, default=10, help="Number of threads for crawling")
    args = parser.parse_args(args)
    # Check if the target is a file
    if os.path.isfile(args.target):
        print(f"[*] Starting batch scan from file: {args.target}")
        with open(args.target, 'r', encoding=config.Config.FILE_ENCODING) as f:
            domains = [line.strip() for line in f if line.strip()]

        if not domains:
            print("[-] The provided file is empty. Exiting.")
            return

        for domain in tqdm(domains, desc="Scanning domains from file"):
            # Wildcard domains found in a file need to be handled separately
            if '*' in domain:
                try:
                    root_domain = domain.replace('*.', '').lstrip('http://').lstrip('https://').strip('/')
                    print(f"[*] Querying crt.sh for subdomains of: {root_domain}...")

                    subdomain_finder = finder.finder()
                    found_subdomains = subdomain_finder.find_subdomains(root_domain)

                    if not found_subdomains:
                        print(f"[!] No subdomains found for {root_domain}. Skipping.")
                        continue

                    print(f"[+] Found {len(found_subdomains)} subdomains. Starting scans...")

                    for subdomain in tqdm(found_subdomains, desc="Scanning subdomains"):
                        target_url = Utils.normalize_url(subdomain)
                        print(f"\n[*] Starting scan for discovered subdomain: {target_url}")
                        basic_scanner = BasicScanner(target_url, args.full_port_scan, args.output, args.cve_db,
                                                   args.crawl, args.max_pages, args.max_depth, args.crawl_threads)
                        basic_scanner.initialize_and_scan()
                except Exception as e:
                    print(f"[-] An error occurred during wildcard scan for {domain}: {e}")
            else:
                # Standard single target from file
                target_url = Utils.normalize_url(domain)
                print(f"\n[*] Starting scan for: {target_url}")
                basic_scanner = BasicScanner(target_url, args.full_port_scan, args.output, args.cve_db,
                                           args.crawl, args.max_pages, args.max_depth, args.crawl_threads)
                basic_scanner.initialize_and_scan()
    # Check if it's a wildcard scan
    elif '*' in args.target:
        try:
            root_domain = args.target.replace('*.', '').lstrip('http://').lstrip('https://').strip('/')
            print(f"[*] Querying crt.sh for subdomains of: {root_domain}...")

            subdomain_finder = finder.finder()
            found_subdomains = subdomain_finder.find_subdomains(root_domain)

            if not found_subdomains:
                print(f"[!] No subdomains found for {root_domain}. Exiting.")
                return

            print(f"[+] Found {len(found_subdomains)} subdomains. Starting scans...")

            for subdomain in tqdm(found_subdomains, desc="Scanning subdomains"):
                target_url = Utils.normalize_url(subdomain)
                print(f"\n[*] Starting scan for discovered subdomain: {target_url}")

                basic_scanner = BasicScanner(hostname=target_url, all_ports=args.full_port_scan, output_dir=args.output,
                                        cve_db_path=args.cve_db, crawl_website=args.crawl,
                                        max_pages=args.max_pages, max_depth=args.max_depth,
                                        crawl_threads=args.crawl_threads)
                basic_scanner.initialize_and_scan()

        except Exception as e:
            print(f"[-] An error occurred during wildcard scan: {e}")

    else:
        # Standard single target scan
        print(f"[*] Starting single target scan for: {args.target}")
        scan = BasicScanner(hostname=args.target, all_ports=args.full_port_scan, output_dir=args.output,
                       cve_db_path=args.cve_db, crawl_website=args.crawl,
                       max_pages=args.max_pages, max_depth=args.max_depth,
                       crawl_threads=args.crawl_threads)
        scan.initialize_and_scan()

    print("\n[+] All scans completed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Vulnerability Scanner")
    parser.add_argument("target", help="The target URL or a wildcard domain")
    parser.add_argument("--full-port-scan", action="store_true", help="Perform a full port scan on all 65535 ports")
    parser.add_argument("-o", "--output", default=config.Config.DEFAULT_OUTPUT_DIR, help="Output directory")
    parser.add_argument("--cve-db", default=config.Config.CVE_DB_PATH, help="Path to the CVE database JSON file.")
    parser.add_argument("--crawl", action="store_true", help="Crawl the website to discover multiple pages")
    parser.add_argument("--max-pages", type=int, default=100, help="Maximum number of pages to crawl")
    parser.add_argument("--max-depth", type=int, default=3, help="Maximum crawl depth")
    parser.add_argument("--crawl-threads", type=int, default=10, help="Number of threads for crawling")
    args = parser.parse_args()

    # Call the main function with parsed arguments
    args_list = [args.target]
    if args.full_port_scan:
        args_list.append('--full-port-scan')
    args_list.extend(['-o', args.output, '--cve-db', args.cve_db])
    if args.crawl:
        args_list.append('--crawl')
    args_list.extend(['--max-pages', str(args.max_pages), '--max-depth', str(args.max_depth),
                     '--crawl-threads', str(args.crawl_threads)])
    main_from_main(args_list)
