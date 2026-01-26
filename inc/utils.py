"""
Utility functions for H4x0r Suite.
Provides common helper functions used across modules.
"""

import socket
import re
from urllib.parse import urlparse
from datetime import datetime
from typing import Optional, List


class Utils:
    """Utility class with static methods for common operations."""

    @staticmethod
    def get_current_time() -> str:
        """Returns the current time in a human-readable format."""
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    @staticmethod
    def normalize_url(url: str) -> str:
        """
        Normalizes a URL by adding 'http://' if the scheme is missing.

        Args:
            url (str): The URL to normalize.

        Returns:
            str: The normalized URL.
        """
        if not url:
            raise ValueError("URL cannot be empty")

        if not url.startswith(('http://', 'https://')):
            return 'http://' + url
        return url.rstrip('/')

    @staticmethod
    def sanitize_domain(domain: str) -> str:
        """
        Sanitizes a domain string to remove common prefixes.

        Args:
            domain (str): The domain to sanitize.

        Returns:
            str: The sanitized domain.
        """
        if not domain:
            return ""

        sanitized = domain.lstrip('*.').replace('http://', '').replace('https://', '')
        return sanitized.rstrip('/')

    @staticmethod
    def is_wildcard(target: str) -> bool:
        """
        Checks if a target is a wildcard domain.

        Args:
            target (str): The target to check.

        Returns:
            bool: True if wildcard, False otherwise.
        """
        return target.startswith('*.')

    @staticmethod
    def resolve_hostname(hostname: str) -> bool:
        """
        Resolves a hostname to an IP address to check for validity.

        Args:
            hostname (str): The hostname to resolve.

        Returns:
            bool: True if resolvable, False otherwise.
        """
        try:
            socket.gethostbyname(hostname)
            return True
        except socket.gaierror:
            return False

    @staticmethod
    def validate_url(url: str) -> bool:
        """
        Validates if a string is a valid URL.

        Args:
            url (str): The URL to validate.

        Returns:
            bool: True if valid URL, False otherwise.
        """
        try:
            result = urlparse(url)
            return all([result.scheme, result.netloc])
        except Exception:
            return False

    @staticmethod
    def extract_domain_from_url(url: str) -> Optional[str]:
        """
        Extracts the domain from a URL.

        Args:
            url (str): The URL to extract domain from.

        Returns:
            Optional[str]: The domain or None if invalid.
        """
        try:
            parsed = urlparse(url)
            return parsed.netloc
        except Exception:
            return None

    @staticmethod
    def resolve_targets(target: str) -> List[str]:
        """
        Resolves a target string into a list of scannable URLs.
        Handles file paths, wildcard domains, and single URLs.

        Args:
            target (str): The target string (e.g., 'targets.txt', '*.example.com', 'http://example.com').

        Returns:
            List[str]: A list of unique, normalized URLs to scan.
        """
        # Local imports to avoid circular dependencies and keep utils lightweight at module level.
        import os
        from finder import Finder
        import config

        targets_to_scan = []

        if os.path.isfile(target):
            print(f"[*] Reading targets from file: {target}")
            try:
                with open(target, 'r', encoding=config.Config.FILE_ENCODING) as f:
                    initial_targets = [line.strip() for line in f if line.strip()]
                if not initial_targets:
                    print("[-] The provided file is empty.")
                    return []
            except Exception as e:
                print(f"[-] Error reading target file {target}: {e}")
                return []
        else:
            initial_targets = [target]

        for item in initial_targets:
            if Utils.is_wildcard(item):
                try:
                    root_domain = Utils.sanitize_domain(item)
                    print(f"[*] Querying crt.sh for subdomains of: {root_domain}...")
                    subdomain_finder = Finder()
                    found_subdomains = subdomain_finder.find_subdomains(root_domain)

                    if found_subdomains:
                        print(f"[+] Found {len(found_subdomains)} subdomains for {root_domain}.")
                        for sub in found_subdomains:
                            targets_to_scan.append(Utils.normalize_url(sub))
                    else:
                        print(f"[!] No subdomains found for {root_domain}. Skipping.")
                except Exception as e:
                    print(f"[-] An error occurred during wildcard expansion for {item}: {e}")
            else:
                targets_to_scan.append(Utils.normalize_url(item))

        return sorted(list(set(targets_to_scan)))