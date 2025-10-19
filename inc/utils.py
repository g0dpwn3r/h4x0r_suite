"""
Utility functions for H4x0r Suite.
Provides common helper functions used across modules.
"""

import socket
import re
from urllib.parse import urlparse
from datetime import datetime
from typing import Optional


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