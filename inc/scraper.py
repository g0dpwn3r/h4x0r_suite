import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse
from tqdm import tqdm
import argparse


class HackerTools:
    """
    A simple web scraping tool to extract links from a given URL.
    """

    def __init__(self):
        self.scraped_links = set()

    def scrape_links(self, url: str):
        """
        Scrapes all unique links from the provided URL.

        Args:
            url (str): The target URL to scrape.
        """
        if not urlparse(url).scheme:
            url = "http://" + url
            print(f"[*] Assuming http:// prefix. New URL: {url}")

        print(f"[*] Starting to scrape links from: {url}")

        try:
            response = requests.get(url, timeout=10)
            response.raise_for_status()  # Raise an HTTPError for bad responses (4xx or 5xx)

            soup = BeautifulSoup(response.text, 'html.parser')

            # Find all <a> tags (links)
            links = soup.find_all('a', href=True)

            if not links:
                print("[-] No links found on this page.")
                return

            print(f"[+] Found {len(links)} potential links. Processing...")

            for link in tqdm(links, desc="Processing links"):
                href = link.get('href')
                full_url = urljoin(url, href)

                # Check if the URL is valid and not a fragment or a mailto link
                parsed_url = urlparse(full_url)
                if parsed_url.scheme in ['http',
                                         'https'] and parsed_url.netloc and '#' not in full_url and 'mailto:' not in full_url:
                    self.scraped_links.add(full_url)

            self.display_results()

        except requests.exceptions.RequestException as e:
            print(f"[-] An error occurred while scraping {url}: {e}")
        except Exception as e:
            print(f"[-] An unexpected error occurred: {e}")

    def display_results(self):
        """
        Displays the unique scraped links to the user.
        """
        if not self.scraped_links:
            print("\n[-] No valid links were scraped.")
            return

        print(f"\n[+] Scraped {len(self.scraped_links)} unique links:")
        for i, link in enumerate(sorted(list(self.scraped_links))):
            print(f"    {i + 1}. {link}")

        print("\n[+] Web scraping completed.")


def add_arguments(parser: argparse.ArgumentParser):
    """Adds scraper tool arguments to the parser."""
    parser.add_argument("target", help="URL to scrape")


def run(args: argparse.Namespace):
    """Runs the web scraper tool."""
    scraper = HackerTools()
    scraper.scrape_links(args.target)


def main():
    """Main entry point for standalone execution."""
    parser = argparse.ArgumentParser(description="A simple web scraping tool to extract links from a given URL.")
    add_arguments(parser)
    args = parser.parse_args()
    run(args)


if __name__ == "__main__":
    main()
