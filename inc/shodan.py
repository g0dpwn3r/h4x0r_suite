#!/usr/bin/env python3

import argparse
import requests
from bs4 import BeautifulSoup
import urllib.parse
import time
import os
import sys

headers = {
    "Accept-Language": "en-US",
    "Upgrade-Insecure-Requests": "1",
    "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_11_5) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/53.0.2767.4 Safari/537.36 OPR/40.0.2280.0 (Edition developer)"
}

def shodan_login(session, username, password, debug=False):
    login_url = "https://account.shodan.io/login"
    payload = {
        "username": username,
        "password": password,
        "grant_type": "password",
        "continue": "https://account.shodan.io/",
        "login_submit": "Log in"
    }

    resp = session.post(login_url, data=payload, headers=headers, allow_redirects=False)

    if debug:
        print("[DEBUG] Login response status:", resp.status_code)
        print("[DEBUG] Set-Cookie headers:", resp.headers.get("Set-Cookie", ""))

    if "alert alert-error" in resp.text:
        print("[!] Login failed. Check credentials.")
        sys.exit(1)

def scrape_shodan(session, query, filename, username, password, debug=False):
    base_url = "https://www.shodan.io/search?query="
    query_url = base_url + urllib.parse.quote_plus(query)

    if os.path.exists(filename):
        os.remove(filename)

    page = 1
    seen_hosts = set()

    while True:
        url = query_url + f"&page={page}" if page > 1 else query_url

        print(f"Processing page #{page}...")

        resp = session.get(url, headers=headers)
        time.sleep(10)
        shodan_login(session, username, password, debug=debug)
        if debug:
            print(f"[DEBUG] HTTP {resp.status_code}")
            print(f"[DEBUG] URL: {url}")

        if 'Please purchase a Shodan membership' in resp.text:
            print("[i] Reached page limit for free users.")
            break
        if "alert alert-error" in resp.text:
            print("[!] An error occurred during scraping.")
            break
        elif 'No results found' in resp.text:
            print("[i] No results found.")
            break
        elif 'Please purchase a Shodan membership' in resp.text:
            print("[i] Reached page limit for free users.")
            break

        soup = BeautifulSoup(resp.text, "html.parser")
        results = soup.find_all("div", class_="heading")

        if not results:
            print("[i] No IPs found on this page.")
            break

        with open(filename, "a") as f:
            for result in results:
                ip = result.text.strip()
                ip = ip.split('\n')[0]
                if ip and ip not in seen_hosts:
                    if debug:
                        print(f"[+] Found host: {ip}")
                    seen_hosts.add(ip)
                    f.write(ip + "\n")

        print(f"[*] Found {len(results)} hosts on page #{page}. Total unique: {len(seen_hosts)}")

        if 'class="button">Next</a>' in resp.text:
            page += 1
            time.sleep(15)
        else:
            break

def main():
    parser = argparse.ArgumentParser(description="Scrape Shodan.io via web interface")
    parser.add_argument("-U", "--username", required=True, help="Shodan username")
    parser.add_argument("-P", "--password", required=True, help="Shodan password")
    parser.add_argument("-O", "--output", required=True, help="Output file to save IPs")
    parser.add_argument("-Q", "--query", required=True, help="Shodan search query (in quotes)")
    parser.add_argument("-D", "--debug", action="store_true", help="Enable debug output")
    args = parser.parse_args()

    session = requests.Session()
    shodan_login(session, args.username, args.password, args.debug)
    scrape_shodan(session, args.query, args.output, args.username, args.password, args.debug)

if __name__ == "__main__":
    main()
