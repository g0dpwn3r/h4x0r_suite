import argparse
import requests
import sys
import json
import re


class Finder:
    """
    A tool to find subdomains for a given root domain using Certificate Transparency logs (crt.sh).
    """

    def __init__(self):
        self.crtsh_url = "https://crt.sh/?q=%25.{domain}&output=json"

    def _extract_domains_from_crtsh_json(self, json_data, root_domain):
        """
        Parses the JSON response from crt.sh and extracts unique subdomains.
        """
        subdomains = set()
        if not json_data:
            return list(subdomains)

        for entry in json_data:
            name_value = entry.get('name_value')
            if name_value:
                # crt.sh returns domains separated by newlines in 'name_value'
                for domain_entry in name_value.split('\n'):
                    # Remove wildcard prefix if present (*.)
                    domain_entry = domain_entry.lstrip('*.')

                    # Ensure the extracted domain is a subdomain of the root domain
                    # and is not just the root domain itself
                    if domain_entry.endswith(f".{root_domain}") or domain_entry == root_domain:
                        # Add only unique subdomains
                        subdomains.add(domain_entry)

        # Optionally, remove the root domain itself if only strict subdomains are desired
        if root_domain in subdomains:
            subdomains.remove(root_domain)

        return sorted(list(subdomains))

    @staticmethod
    def sanitize_domain(domain: str) -> str:
        """
        Strips wildcard and ensures the domain is valid.

        Args:
            domain (str): The domain to sanitize.

        Returns:
            str: The sanitized domain.
        """
        # Remove leading "*." if present
        if domain.startswith("*."):
            domain = domain[2:]
        return domain

    def find_subdomains(self, domain):
        """
        Finds subdomains for the given root domain using crt.sh.
        :param domain: The root domain (e.g., "example.com").
        :return: A list of unique subdomains, or None if an error occurs.
        """

        sanitized_domain = self.sanitize_domain(domain)
        if not sanitized_domain:
            print("[-] Error: Invalid domain provided for subdomain lookup.")
            return None

        lookup_url = self.crtsh_url.format(domain=sanitized_domain)

        try:
            response = requests.get(lookup_url, timeout=35)
            response.raise_for_status()  # Raise an HTTPError for bad responses (4xx or 5xx)

            json_data = response.json()

            subdomains = self._extract_domains_from_crtsh_json(json_data, sanitized_domain)
            only_subs = [d for d in subdomains if d != sanitized_domain]

            return only_subs

        except requests.exceptions.Timeout:
            print(f"[-] Error: Request to crt.sh timed out after 35 seconds.")
            return None
        except requests.exceptions.HTTPError as e:
            print(f"[-] HTTP Error accessing crt.sh: {e}")
            return None
        except requests.exceptions.RequestException as e:
            print(f"[-] Network or connection error: {e}")
            return None
        except json.JSONDecodeError:
            print(f"[-] Error: Could not decode JSON response from crt.sh. Response content might be invalid.")
            print(f"    Raw response (first 500 chars): {response.text[:500]}...")
            return None
        except Exception as e:
            print(f"[-] An unexpected error occurred: {e}")
            return None


def add_arguments(parser: argparse.ArgumentParser):
    """Adds finder tool arguments to the parser."""
    parser.add_argument(
        '-d', '--domain',
        type=str,
        required=True,
        help='The root domain to find subdomains for (e.g., example.com)'
    )


def run(args: argparse.Namespace):
    """Runs the subdomain finder tool."""
    finder_instance = Finder()
    print(f"[*] Querying crt.sh for subdomains of: {args.domain}...")
    subdomains = finder_instance.find_subdomains(args.domain)

    if subdomains is None:
        # An error occurred and was printed by the find_subdomains method.
        return

    if not subdomains:
        print(f"[-] No subdomains found for {args.domain} via crt.sh.")
    else:
        print(f"[+] Found {len(subdomains)} unique subdomains for {args.domain}:")
        for sub in subdomains:
            print(f"    - {sub}")

def main():
    """Main entry point for standalone execution."""
    parser = argparse.ArgumentParser(
        description='Find subdomains for a given domain using Certificate Transparency logs (crt.sh).',
        formatter_class=argparse.RawTextHelpFormatter
    )
    add_arguments(parser)
    args = parser.parse_args()
    run(args)


if __name__ == "__main__":
    main()