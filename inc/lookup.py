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
    Klasse voor het uitvoeren van WHOIS-zoekopdrachten.
    """

    def whois_lookup(self, target: str):
        """
        Voert een WHOIS-zoekopdracht uit op een URL of domein.
        :param target: De URL of het domein om op te zoeken.
        """
        try:
            domain = self._extract_domain(target)
            print(f"[*] Bezig met WHOIS-zoekopdracht voor: {domain}")

            # Voert de WHOIS-zoekopdracht uit
            whois_info = whois.whois(domain)

            if whois_info:
                print("\n[+] Zoekopdracht voltooid. Hier is de informatie:")
                # Print de informatie op een leesbare manier
                for key, value in whois_info.items():
                    print(f"- {key.capitalize().replace('_', ' ')}: {value}")
            else:
                print(f"[!] Geen WHOIS-informatie gevonden voor {domain}.")

        except whois.parser.PywhoisError as e:
            print(f"[!] Fout bij het verwerken van de WHOIS-informatie voor {domain}: {e}")
        except Exception as e:
            print(f"[!] Een onverwachte fout opgetreden: {e}")

    @staticmethod
    def _extract_domain(url: str) -> str:
        """
        Extraheert het domein uit een URL.
        """
        # Controleer of het al een domein is zonder schema
        if '.' in url and '/' not in url:
            return url

        # Parse de URL om het netloc (domein) te extraheren
        parsed_url = urlparse(url)
        if parsed_url.netloc:
            return parsed_url.netloc
        elif parsed_url.path:
            return parsed_url.path
        else:
            raise ValueError("Ongeldige URL of domein.")


def main_from_main(args_list: list):
    """
    Belangrijkste toegangspunt voor lookup.py wanneer het wordt aangeroepen vanuit main.py.
    """
    parser = argparse.ArgumentParser(description='Whois Lookup Tool')
    parser.add_argument("target", help="URL of domein om op te zoeken")
    args = parser.parse_args(args_list)

    lookup_tool = WhoisLookupTool()
    lookup_tool.whois_lookup(args.target)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description='Whois Lookup Tool')
    parser.add_argument("target", help="URL of domein om op te zoeken")
    args = parser.parse_args()

    lookup_tool = WhoisLookupTool()
    lookup_tool.whois_lookup(args.target)
