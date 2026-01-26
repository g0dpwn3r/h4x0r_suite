#!/usr/bin/env python3
"""
A simple WHOIS lookup tool for a single domain.
"""
import whois
import sys
import argparse
from urllib.parse import urlparse


class WhoisLookupTool:
    """
    Class for performing WHOIS lookups.
    """

    def whois_lookup(self, target: str):
        """
        Performs a WHOIS lookup on a URL or domain.
        :param target: The URL or domain to look up.
        """
        try:
            domain = self._extract_domain(target)
            print(f"[*] Performing WHOIS lookup for: {domain}")

            # Perform the WHOIS lookup
            whois_info = whois.whois(domain)

            if whois_info:
                print("\n[+] Lookup complete. Here is the information:")
                # Print the information in a readable format
                for key, value in whois_info.items():
                    print(f"- {key.capitalize().replace('_', ' ')}: {value}")
            else:
                print(f"[!] No WHOIS information found for {domain}.")

        except whois.parser.PywhoisError as e:
            print(f"[!] Error processing WHOIS information for {domain}: {e}")
        except Exception as e:
            print(f"[!] An unexpected error occurred: {e}")

    @staticmethod
    def _extract_domain(url: str) -> str:
        """
        Extracts the domain from a URL.
        """
        # Check if it's already a domain without a scheme
        if '.' in url and '/' not in url:
            return url

        # Parse the URL to extract the netloc (domain)
        parsed_url = urlparse(url)
        if parsed_url.netloc:
            return parsed_url.netloc
        elif parsed_url.path:
            return parsed_url.path
        else:
            raise ValueError("Invalid URL or domain.")


def add_arguments(parser: argparse.ArgumentParser):
    """Adds whois lookup tool arguments to the parser."""
    parser.add_argument("target", help="URL or domain to look up")


def run(args: argparse.Namespace):
    """Runs the whois lookup tool."""
    lookup_tool = WhoisLookupTool()
    lookup_tool.whois_lookup(args.target)


def main():
    """Main entry point for standalone execution."""
    parser = argparse.ArgumentParser(description='Whois Lookup Tool')
    add_arguments(parser)
    args = parser.parse_args()
    run(args)


if __name__ == "__main__":
    main()
