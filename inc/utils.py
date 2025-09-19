import socket
import re
from urllib.parse import urlparse
from datetime import datetime


class utils:
    @staticmethod
    def get_current_time():
        """Returns the current time in a human-readable format."""
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    @staticmethod
    def normalize_url(url: str) -> str:
        """
        Normalizes a URL by adding 'http://' if the scheme is missing.
        """
        if not url.startswith(('http://', 'https://')):
            return 'http://' + url
        return url.rstrip('/')

    @staticmethod
    def sanitize_domain(domain: str) -> str:
        """Sanitizes a domain string to remove common prefixes."""
        sanitized = domain.lstrip('*.').replace('http://', '').replace('https://', '')
        return sanitized.rstrip('/')

    @staticmethod
    def is_wildcard(target: str) -> bool:
        """Checks if a target is a wildcard domain."""
        return target.startswith('*.')

    @staticmethod
    def resolve_hostname(hostname: str) -> bool:
        """
        Resolves a hostname to an IP address to check for validity.
        """
        try:
            socket.gethostbyname(hostname)
            return True
        except socket.gaierror:
            return False