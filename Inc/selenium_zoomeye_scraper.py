#!/usr/bin/env python3
"""
Extract IPs from ZoomEye using Selenium for JavaScript-heavy pages
"""
import argparse
import time
import re
from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
from selenium.common.exceptions import TimeoutException, WebDriverException
from urllib.parse import quote


def setup_driver(headless=True):
    """Setup Chrome driver with appropriate options"""
    chrome_options = Options()
    if headless:
        chrome_options.add_argument("--headless")
    chrome_options.add_argument("--no-sandbox")
    chrome_options.add_argument("--disable-dev-shm-usage")
    chrome_options.add_argument("--disable-gpu")
    chrome_options.add_argument("--window-size=1920,1080")
    chrome_options.add_argument(
        "--user-agent=Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36")

    try:
        driver = webdriver.Chrome(options=chrome_options)
        return driver
    except WebDriverException as e:
        print(f"[!] Error setting up Chrome driver: {e}")
        print("[!] Make sure ChromeDriver is installed and in PATH")
        print("[!] Install with: apt install chromium-chromedriver")
        return None


def extract_ips_with_selenium(query, pages=3, headless=True):
    """Extract IPs using Selenium to handle JavaScript rendering"""
    driver = setup_driver(headless)
    if not driver:
        return []

    all_ips = []

    try:
        for page in range(1, pages + 1):
            encoded_query = quote(query)
            url = f"https://www.zoomeye.org/searchResult?q={encoded_query}&page={page}&pageSize=20"

            print(f"[*] Loading page {page}: {url}")
            driver.get(url)

            # Wait for page to load and content to render
            try:
                # Wait for search results container or any content to load
                WebDriverWait(driver, 15).until(
                    lambda d: d.execute_script("return document.readyState") == "complete"
                )

                # Additional wait for dynamic content
                time.sleep(5)

                # Try to wait for specific elements that might contain results
                selectors_to_wait = [
                    "[class*='search']",
                    "[class*='result']",
                    "[class*='ip']",
                    "[class*='host']"
                ]

                for selector in selectors_to_wait:
                    try:
                        WebDriverWait(driver, 3).until(
                            EC.presence_of_element_located((By.CSS_SELECTOR, selector))
                        )
                        print(f"[DEBUG] Found elements matching: {selector}")
                        break
                    except TimeoutException:
                        continue

            except TimeoutException:
                print(f"[!] Timeout waiting for page {page} to load")

            # Get page source after JavaScript execution
            page_source = driver.page_source

            # Save debug HTML
            with open(f'selenium_debug_page_{page}.html', 'w', encoding='utf-8') as f:
                f.write(page_source)
            print(f"[DEBUG] Saved rendered HTML to selenium_debug_page_{page}.html")

            # Extract IPs from rendered content
            ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
            found_ips = re.findall(ip_pattern, page_source)

            valid_ips = []
            for ip in found_ips:
                try:
                    parts = [int(part) for part in ip.split('.')]
                    if all(0 <= part <= 255 for part in parts):
                        # Exclude private/reserved ranges
                        if not (ip.startswith(('127.', '0.', '255.', '10.', '172.16.', '192.168.')) or
                                ip.endswith(('.0', '.255')) or
                                ip in ['0.0.0.0', '255.255.255.255']):
                            valid_ips.append(ip)
                except ValueError:
                    continue

            unique_page_ips = list(set(valid_ips))
            all_ips.extend(unique_page_ips)
            print(f"[*] Page {page}: Found {len(unique_page_ips)} valid IPs")

            if unique_page_ips:
                print(f"[DEBUG] Sample IPs: {unique_page_ips[:3]}")

            # Check for "no results" or end of results
            page_text = driver.find_element(By.TAG_NAME, "body").text.lower()
            if "no results" in page_text or "没有找到" in page_text:
                print("[*] No more results found")
                break

            time.sleep(3)  # Delay between pages

    except Exception as e:
        print(f"[!] Error during scraping: {e}")
    finally:
        driver.quit()

    return list(set(all_ips))


def main():
    parser = argparse.ArgumentParser(description='Extract IPs from ZoomEye using Selenium')
    parser.add_argument('-q', '--query',
                        default='(os="Windows" && service="smb") || (os="Windows" && app="MS10-061")',
                        help='ZoomEye search query')
    parser.add_argument('-p', '--pages', type=int, default=3, help='Number of pages to scrape')
    parser.add_argument('-o', '--output', default='zoomeye_selenium_ips.txt', help='Output file')
    parser.add_argument('--no-headless', action='store_true', help='Run browser in visible mode')

    args = parser.parse_args()

    print(f"[*] Starting Selenium-based ZoomEye scraping")
    print(f"[*] Query: {args.query}")
    print(f"[*] Pages: {args.pages}")

    ips = extract_ips_with_selenium(args.query, args.pages, headless=not args.no_headless)

    if ips:
        with open(args.output, 'w') as f:
            for ip in ips:
                f.write(f"{ip}\n")

        print(f"[*] Found {len(ips)} unique IPs")
        print(f"[*] Saved to {args.output}")

        # Show preview
        print("[*] Preview of found IPs:")
        for ip in ips[:10]:
            print(f"    {ip}")
        if len(ips) > 10:
            print(f"    ... and {len(ips) - 10} more")
    else:
        print("[!] No IPs found")
        print("[*] Check the debug HTML files to see what content was loaded")


if __name__ == "__main__":
    main()
