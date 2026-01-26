#!/usr/bin/env python3
"""
Enhanced Vulnerability Scanner with Directory Enumeration and Nuclei Integration
"""

"""
Enhanced Vulnerability Scanner for H4x0r Suite.
Provides directory enumeration, Nuclei integration, and advanced scanning features.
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

import config
from cve_checker import CVEChecker
from utils import Utils
from vulnerability_checks import VulnerabilityChecks
from port_scanner import PortScanner
from report_generator import ReportGenerator
from finder import Finder


class EnhancedScanner:
    """
    Enhanced vulnerability scanner with directory enumeration and Nuclei integration.
    """

    def __init__(self, target: str, output_dir: str = None, threads: int = None,
                 cve_db_path: str = None, crawl_website: bool = False,
                 max_pages: int = 100, max_depth: int = 3, crawl_threads: int = 10):
        """
        Initialize the enhanced scanner.

        Args:
            target (str): Target URL to scan
            output_dir (str): Output directory for results
            threads (int): Number of threads for operations
            cve_db_path (str): Path to CVE database
            crawl_website (bool): Whether to crawl the website for multiple pages
            max_pages (int): Maximum number of pages to crawl
            max_depth (int): Maximum crawl depth
            crawl_threads (int): Number of threads for crawling
        """
        self.target = Utils.normalize_url(target)
        self.output_dir = output_dir or config.Config.DEFAULT_OUTPUT_DIR
        self.threads = threads or config.Config.DEFAULT_THREADS
        self.cve_db_path = cve_db_path or config.Config.CVE_DB_PATH
        self.crawl_website = crawl_website
        self.max_pages = max_pages or config.Config.DEFAULT_CRAWL_MAX_PAGES
        self.max_depth = max_depth or config.Config.DEFAULT_CRAWL_MAX_DEPTH
        self.crawl_threads = crawl_threads or config.Config.DEFAULT_CRAWL_THREADS
        self.cve_checker = CVEChecker(self.cve_db_path)
        self.port_scanner = PortScanner(self.target)
        self.report_generator = ReportGenerator(self.output_dir)
        self.common_dirs = config.Config.COMMON_DIRS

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

    def _resolve(self) -> bool:
        """
        Resolves the hostname to an IP address to check if it's a valid target.

        Returns:
            bool: True if hostname resolves, False otherwise
        """
        try:
            # Attempt to resolve the hostname.
            # This can fail for invalid domain names like an empty string.
            socket.gethostbyname(urlparse(self.target).netloc)
            return True
        except (socket.gaierror, socket.timeout, UnicodeError) as e:
            tqdm.write(f"[-] Invalid target '{self.target}': {e}")
            return False

    def enumerate_directories(self) -> list:
        """
        Enumerates common directories on the target and updates the results.

        Returns:
            list: List of found directories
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
            return []

        self.results['directories'] = found_dirs
        tqdm.write("[+] Directory Enumeration completed.")
        return found_dirs

    def _check_dir(self, directory: str) -> str:
        """
        Check if a directory exists on the target.

        Args:
            directory (str): Directory path to check

        Returns:
            str: URL if directory exists, None otherwise
        """
        url = urljoin(self.target, directory)
        try:
            response = requests.head(url, allow_redirects=True, timeout=config.Config.REQUEST_TIMEOUT)
            if response.status_code == 200:
                return url
        except requests.exceptions.RequestException:
            pass
        return None

    def run_nuclei_scan(self) -> None:
        """
        Runs a Nuclei scan on the target using a subprocess.
        """
        tqdm.write("[*] Starting Nuclei Scan...")
        output_file = os.path.join(self.output_dir, f"{urlparse(self.target).netloc}_nuclei.json")

        command = config.Config.NUCLEI_COMMAND.copy()
        command[1] = self.target  # Replace target placeholder
        command[5] = output_file  # Replace output file placeholder

        try:
            process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            stdout, stderr = process.communicate(timeout=config.Config.NUCLEI_TIMEOUT)

            if process.returncode != 0:
                tqdm.write(f"[-] Nuclei scan failed with an error: {stderr}")
            else:
                if os.path.exists(output_file):
                    with open(output_file, 'r', encoding=config.Config.FILE_ENCODING) as f:
                        nuclei_json_output = f.readlines()
                    self.results['nuclei_results'] = [json.loads(line) for line in nuclei_json_output]
                    tqdm.write("[+] Nuclei Scan completed successfully.")
        except FileNotFoundError:
            tqdm.write("[-] Error: Nuclei not found. Make sure it's installed and in your PATH.")
        except subprocess.TimeoutExpired:
            tqdm.write("[-] Error: Nuclei scan timed out.")
        except Exception as e:
            tqdm.write(f"[-] An unexpected error occurred during Nuclei scan: {e}")

    def run_full_scan(self) -> None:
        """
        Orchestrates all enhanced scan methods.
        """
        if not self._resolve():
            tqdm.write(f"[-] Skipping enhanced scan for {self.target} as it's not a valid target.")
            return

        tqdm.write(f"[*] Starting full enhanced scan for: {self.target}")

        # Web crawling if enabled
        urls_to_scan = [self.target]
        if self.crawl_website:
            tqdm.write("[*] Starting web crawling...")
            from crawler import WebCrawler
            crawler = WebCrawler(self.target, self.max_pages, self.max_depth, self.crawl_threads)
            discovered_urls = crawler.crawl()
            urls_to_scan = discovered_urls
            self.results['crawled_urls'] = discovered_urls
            tqdm.write(f"[+] Crawled {len(discovered_urls)} URLs")

        # Initialize vulnerability checker with URLs
        self.vuln_checker = VulnerabilityChecks(self.target, self.cve_db_path, urls_to_scan)

        # Run port scan
        self.results['ports'] = self.port_scanner.scan_ports()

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

    Args:
        args: List of command line arguments
    """
    parser = argparse.ArgumentParser(
        description="Enhanced vulnerability scanner for a single target, a list of targets from a file, or a wildcard domain.")
    parser.add_argument("target", help="The target URL or a wildcard domain")
    parser.add_argument("-o", "--output", default=config.Config.DEFAULT_OUTPUT_DIR, help="Output directory")
    parser.add_argument("-t", "--threads", type=int, default=config.Config.DEFAULT_THREADS, help="Number of threads for directory enumeration")
    parser.add_argument("--dirs-only", action="store_true", help="Only run directory enumeration")
    parser.add_argument("--nuclei-only", action="store_true", help="Only run nuclei scan")
    parser.add_argument("--cve-db", default=config.Config.CVE_DB_PATH, help="Path to the CVE database JSON file.")
    parser.add_argument("--crawl", action="store_true", help="Crawl the website to discover multiple pages")
    parser.add_argument("--max-pages", type=int, default=100, help="Maximum number of pages to crawl")
    parser.add_argument("--max-depth", type=int, default=3, help="Maximum crawl depth")
    parser.add_argument("--crawl-threads", type=int, default=10, help="Number of threads for crawling")
    args = parser.parse_args(args)

    targets_to_scan = Utils.resolve_targets(args.target)

    if not targets_to_scan:
        print("[-] No valid targets to scan. Exiting.")
        return

    print(f"\n[+] Starting enhanced scans for {len(targets_to_scan)} target(s)...")
    for target_url in tqdm(targets_to_scan, desc="Overall Scan Progress"):
        print(f"\n[*] Starting enhanced scan for: {target_url}")
        try:
            enhanced_scanner = EnhancedScanner(
                target=target_url,
                output_dir=args.output,
                threads=args.threads,
                cve_db_path=args.cve_db,
                crawl_website=args.crawl,
                max_pages=args.max_pages,
                max_depth=args.max_depth,
                crawl_threads=args.crawl_threads
            )
            if args.dirs_only:
                enhanced_scanner.enumerate_directories()
            elif args.nuclei_only:
                enhanced_scanner.run_nuclei_scan()
            else:
                enhanced_scanner.run_full_scan()
        except Exception as e:
            print(f"[-] An error occurred while scanning {target_url}: {e}")

    print("\n[+] All enhanced scans completed.")


def main():
    """Main entry point for command-line execution."""
    # This allows the script to be run standalone with command-line arguments.
    # The arguments are passed to main_from_main, which handles parsing.
    import sys
    main_from_main(sys.argv[1:])


if __name__ == "__main__":
    main()
