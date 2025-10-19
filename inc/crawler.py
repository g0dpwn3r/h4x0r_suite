"""
Web Crawler Module for H4x0r Suite.
Provides web crawling functionality to discover all pages within a website.
"""

import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse, urlunparse
from urllib.robotparser import RobotFileParser
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Set, List, Optional
import re
from tqdm import tqdm
import config


class WebCrawler:
    """
    Web crawler that discovers all pages within a website while respecting robots.txt and crawl limits.
    """

    def __init__(self, base_url: str, max_pages: int = 100, max_depth: int = 3,
                 threads: int = 10, crawl_delay: float = 1.0):
        """
        Initialize the web crawler.

        Args:
            base_url (str): The starting URL to crawl
            max_pages (int): Maximum number of pages to crawl
            max_depth (int): Maximum crawl depth from base URL
            threads (int): Number of concurrent threads
            crawl_delay (float): Delay between requests in seconds
        """
        self.base_url = self._normalize_url(base_url)
        self.base_domain = urlparse(self.base_url).netloc
        self.max_pages = max_pages
        self.max_depth = max_depth
        self.threads = threads
        self.crawl_delay = crawl_delay

        self.discovered_urls: Set[str] = set()
        self.visited_urls: Set[str] = set()
        self.url_depths: dict = {}
        self.session = requests.Session()
        self.session.timeout = config.Config.REQUEST_TIMEOUT
        self.robots_parser = None
        self.last_request_time = 0

        # Initialize robots.txt parser
        self._load_robots_txt()

    def _normalize_url(self, url: str) -> str:
        """Normalize URL to ensure consistent format."""
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        parsed = urlparse(url)
        # Remove fragments and query params for base URL
        return urlunparse((parsed.scheme, parsed.netloc, parsed.path.rstrip('/'), '', '', ''))

    def _load_robots_txt(self) -> None:
        """Load and parse robots.txt for the domain."""
        try:
            robots_url = urljoin(self.base_url, '/robots.txt')
            self.robots_parser = RobotFileParser()
            self.robots_parser.set_url(robots_url)
            self.robots_parser.read()
            tqdm.write("[+] Loaded robots.txt")
        except Exception as e:
            tqdm.write(f"[!] Could not load robots.txt: {e}")
            self.robots_parser = None

    def _can_fetch(self, url: str) -> bool:
        """Check if URL can be fetched according to robots.txt."""
        if self.robots_parser:
            return self.robots_parser.can_fetch('*', url)
        return True

    def _rate_limited_request(self, url: str) -> Optional[requests.Response]:
        """Make a rate-limited HTTP request."""
        current_time = time.time()
        time_since_last = current_time - self.last_request_time

        if time_since_last < self.crawl_delay:
            time.sleep(self.crawl_delay - time_since_last)

        try:
            response = self.session.get(url, allow_redirects=True)
            self.last_request_time = time.time()
            return response
        except requests.exceptions.RequestException:
            return None

    def _extract_links_from_page(self, url: str, html: str) -> List[str]:
        """Extract all valid links from HTML content."""
        links = []
        try:
            soup = BeautifulSoup(html, 'html.parser')

            # Extract links from <a> tags
            for a_tag in soup.find_all('a', href=True):
                href = a_tag.get('href')
                full_url = urljoin(url, href)

                # Validate URL
                parsed = urlparse(full_url)
                if (parsed.scheme in ['http', 'https'] and
                    parsed.netloc and
                    parsed.netloc == self.base_domain and  # Same domain only
                    '#' not in full_url and  # No fragments
                    not full_url.startswith('mailto:') and
                    not full_url.startswith('javascript:') and
                    self._can_fetch(full_url)):

                    # Normalize the URL (remove fragments, trailing slashes)
                    normalized = urlunparse((parsed.scheme, parsed.netloc, parsed.path.rstrip('/'), '', '', ''))
                    links.append(normalized)

        except Exception as e:
            tqdm.write(f"[!] Error extracting links from {url}: {e}")

        return list(set(links))  # Remove duplicates

    def _crawl_page(self, url: str, depth: int) -> List[str]:
        """Crawl a single page and return discovered links."""
        if url in self.visited_urls or depth > self.max_depth:
            return []

        self.visited_urls.add(url)
        self.url_depths[url] = depth

        response = self._rate_limited_request(url)
        if not response or response.status_code != 200:
            return []

        # Check content type
        content_type = response.headers.get('content-type', '').lower()
        if not content_type.startswith('text/html'):
            return []

        new_links = self._extract_links_from_page(url, response.text)

        # Filter out already discovered URLs
        new_links = [link for link in new_links if link not in self.discovered_urls]

        # Add to discovered set
        self.discovered_urls.update(new_links)

        return new_links

    def crawl(self) -> List[str]:
        """
        Perform the web crawl starting from base_url.

        Returns:
            List[str]: List of all discovered URLs
        """
        tqdm.write(f"[*] Starting web crawl for {self.base_url}")
        tqdm.write(f"[*] Max pages: {self.max_pages}, Max depth: {self.max_depth}")

        # Start with base URL
        self.discovered_urls.add(self.base_url)
        to_crawl = [(self.base_url, 0)]  # (url, depth)

        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            while to_crawl and len(self.visited_urls) < self.max_pages:
                # Submit current batch
                futures = {}
                batch_size = min(self.threads, len(to_crawl))

                for i in range(batch_size):
                    url, depth = to_crawl.pop(0)
                    if url not in self.visited_urls:
                        futures[executor.submit(self._crawl_page, url, depth)] = (url, depth)

                # Process completed crawls
                for future in as_completed(futures):
                    url, depth = futures[future]
                    try:
                        new_links = future.result()
                        # Add new links to crawl queue with increased depth
                        for link in new_links:
                            if link not in self.url_depths and len(self.visited_urls) + len(to_crawl) < self.max_pages:
                                to_crawl.append((link, depth + 1))
                    except Exception as e:
                        tqdm.write(f"[!] Error crawling {url}: {e}")

                # Progress update
                tqdm.write(f"[*] Crawled {len(self.visited_urls)} pages, {len(self.discovered_urls)} URLs discovered")

        # Return all discovered URLs
        result = list(self.discovered_urls)
        tqdm.write(f"[+] Crawl completed. Discovered {len(result)} URLs")
        return result

    def get_discovered_urls(self) -> List[str]:
        """Get all discovered URLs."""
        return list(self.discovered_urls)