import argparse
import whois
import json
import re


class WhoisLookupTool:
    """
    A tool to perform WHOIS lookups for domain names and IP addresses.
    Utilizes the 'python-whois' library for querying WHOIS servers.
    """

    def __init__(self):
        print("[+] WhoisLookupTool initialized.")

    def _is_valid_ip(self, target):
        """Checks if the target string is a valid IPv4 or IPv6 address."""
        try:
            # Using ipaddress module for robust IP validation
            import ipaddress
            ipaddress.ip_address(target)
            return True
        except ValueError:
            return False

    def _is_valid_domain(self, target):
        """
        Performs a simple check if the target string looks like a domain name.
        This is a basic regex, not exhaustive.
        """
        # Regex for common domain characters. Not perfect, but good enough for basic validation.
        domain_regex = r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,6}$"
        return re.match(domain_regex, target) is not None

    def lookup(self, target):
        """
        Performs a WHOIS lookup for the given IP address or domain name.
        :param target: The IP address or domain name to look up.
        :return: A dictionary of WHOIS information or None if lookup fails.
        """
        if not target:
            print("[-] Error: No target provided for WHOIS lookup.")
            return None

        # Basic validation to guide the user/tool
        if self._is_valid_ip(target):
            print(f"[*] Performing WHOIS lookup for IP address: {target}")
            target_type = "IP Address"
        elif self._is_valid_domain(target):
            print(f"[*] Performing WHOIS lookup for domain: {target}")
            target_type = "Domain Name"
        else:
            print(
                f"[-] Error: '{target}' does not appear to be a valid IP address or domain name. Please check your input.")
            return None

        try:
            # The python-whois library automatically handles IP vs. domain
            w = whois.whois(target)

            if w is None or w.status is None and w.text == "":
                print(f"[-] No WHOIS information found for {target_type}: {target}")
                print(
                    f"    (This might happen for private IPs, non-registered domains, or if the WHOIS server is unresponsive/rate-limiting.)")
                return None

            print(f"[+] WHOIS Information for {target}:")

            # Print common WHOIS fields in a readable format
            # Convert single-element lists to strings for cleaner output
            whois_info = {}
            for key, value in w.items():
                if isinstance(value, list) and len(value) == 1:
                    whois_info[key] = value[0]
                else:
                    whois_info[key] = value

                # Format specific fields for readability
                if key == 'creation_date' and value:
                    print(f"    Creation Date: {value}")
                elif key == 'expiration_date' and value:
                    print(f"    Expiration Date: {value}")
                elif key == 'updated_date' and value:
                    print(f"    Updated Date: {value}")
                elif key == 'registrar' and value:
                    print(f"    Registrar: {value}")
                elif key == 'org' and value:
                    print(f"    Organization: {value}")
                elif key == 'address' and value:
                    print(f"    Address: {value}")
                elif key == 'city' and value:
                    print(f"    City: {value}")
                elif key == 'state' and value:
                    print(f"    State/Province: {value}")
                elif key == 'zipcode' and value:
                    print(f"    Zip Code: {value}")
                elif key == 'country' and value:
                    print(f"    Country: {value}")
                elif key == 'email' and value:
                    print(f"    Email: {value}")
                elif key == 'name_servers' and value:
                    print(f"    Name Servers: {', '.join(value) if isinstance(value, list) else value}")
                elif key == 'status' and value:
                    print(f"    Status: {', '.join(value) if isinstance(value, list) else value}")
                # You can add more specific fields to print here.
                # For all raw data, just print(w) or iterate w.items()

            if not whois_info:  # If no specific fields were printed, print raw
                print(json.dumps(w, indent=4, default=str))  # Fallback to raw JSON-like print

            return w.json  # Return raw WHOIS object for programmatic use
        except whois.parser.PywhoisError as e:
            print(f"[-] WHOIS lookup failed for {target}: {e}")
            print(f"    (This might indicate an invalid target, rate limiting, or a temporary network issue.)")
            return None
        except Exception as e:
            print(f"[-] An unexpected error occurred during WHOIS lookup: {e}")
            return None


# Main execution block
if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description='Perform WHOIS lookups for IP addresses or domain names.',
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument(
        '-t', '--target',
        type=str,
        required=True,
        help='The IP address or domain name to perform WHOIS lookup on (e.g., example.com or 8.8.8.8)'
    )

    args = parser.parse_args()

    tool = WhoisLookupTool()
    tool.lookup(args.target)