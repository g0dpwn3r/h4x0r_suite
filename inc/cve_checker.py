# inc/cve_checker.py
import json
import gzip
import os
import re
from typing import Dict, List, Set, Any
from tqdm import tqdm
import requests
from urllib.parse import urlparse


class cve_checker:
    def __init__(self, cve_db_path: str = "nvdcve-1.1-2025.json"):
        self.cve_db_path = cve_db_path
        self.cve_data = {}
        self.load_cve_database()

    def load_cve_database(self):
        """Load CVE database from NVD JSON file"""
        if not os.path.exists(self.cve_db_path):
            tqdm.write(f"[!] CVE database not found at {self.cve_db_path}")
            tqdm.write("[*] Attempting to download NVD CVE database...")
            if not self.download_cve_database():
                tqdm.write("[!] Failed to download CVE database. CVE checks will be limited.")
                return

        try:
            tqdm.write(f"[*] Loading CVE database from {self.cve_db_path}...")

            # Handle both gzipped and regular JSON files
            if self.cve_db_path.endswith('.gz'):
                with gzip.open(self.cve_db_path, 'rt', encoding='utf-8') as f:
                    data = json.load(f)
            else:
                with open(self.cve_db_path, 'r', encoding='utf-8') as f:
                    data = json.load(f)

            # Parse NVD format
            if 'CVE_Items' in data:
                # Old NVD format
                cve_items = data['CVE_Items']
            elif 'vulnerabilities' in data:
                # New NVD format (2.0)
                cve_items = data['vulnerabilities']
            else:
                tqdm.write("[!] Unknown CVE database format")
                return

            tqdm.write(f"[*] Processing {len(cve_items)} CVE entries...")

            for item in tqdm(cve_items, desc="Loading CVEs"):
                try:
                    cve_id = None
                    description = ""
                    affected_products = set()
                    cvss_score = 0.0

                    # Check for 'cve' key and 'id' within it to handle malformed entries
                    if 'cve' in item and 'id' in item['cve']:
                        # This handles the new NVD format (2.0)
                        cve_id = item['cve']['id']
                        description = ""
                        if 'descriptions' in item['cve']:
                            for desc in item['cve']['descriptions']:
                                if desc.get('lang') == 'en':
                                    description = desc.get('value', '')
                                    break

                        if 'configurations' in item['cve']:
                            for config in item['cve']['configurations']:
                                if 'nodes' in config:
                                    for node in config['nodes']:
                                        if 'cpeMatch' in node:
                                            for cpe in node['cpeMatch']:
                                                if cpe.get('vulnerable', True):
                                                    cpe_uri = cpe.get('criteria', '')
                                                    affected_products.add(cpe_uri)

                        if 'metrics' in item['cve']:
                            metrics = item['cve']['metrics']
                            if 'cvssMetricV31' in metrics and metrics['cvssMetricV31']:
                                cvss_score = metrics['cvssMetricV31'][0]['cvssData']['baseScore']
                            elif 'cvssMetricV30' in metrics and metrics['cvssMetricV30']:
                                cvss_score = metrics['cvssMetricV30'][0]['cvssData']['baseScore']
                            elif 'cvssMetricV2' in metrics and metrics['cvssMetricV2']:
                                cvss_score = metrics['cvssMetricV2'][0]['cvssData']['baseScore']

                    elif 'cve' in item and 'CVE_data_meta' in item['cve'] and 'ID' in item['cve']['CVE_data_meta']:
                        # This handles the old NVD format
                        cve_id = item['cve']['CVE_data_meta']['ID']
                        description = ""
                        if 'description' in item['cve'] and 'description_data' in item['cve']['description']:
                            for desc in item['cve']['description']['description_data']:
                                if desc.get('lang') == 'en':
                                    description = desc.get('value', '')
                                    break
                        if 'configurations' in item and 'nodes' in item['configurations']:
                            for node in item['configurations']['nodes']:
                                if 'cpe_match' in node:
                                    for cpe in node['cpe_match']:
                                        if cpe.get('vulnerable', True):
                                            affected_products.add(cpe.get('cpe23Uri', ''))

                        if 'impact' in item and 'baseMetricV3' in item['impact']:
                            cvss_score = item['impact']['baseMetricV3']['cvssV3']['baseScore']
                        elif 'impact' in item and 'baseMetricV2' in item['impact']:
                            cvss_score = item['impact']['baseMetricV2']['cvssV2']['baseScore']

                    if cve_id:
                        self.cve_data[cve_id] = {
                            "description": description,
                            "affected_products": list(affected_products),
                            "cvss_score": cvss_score
                        }
                    else:
                        tqdm.write(f"[!] Malformed CVE entry, skipping: {item.keys()}")

                except KeyError as ke:
                    tqdm.write(
                        f"[!] Malformed CVE entry, skipping. Missing key: {ke}. Entry: {item.get('cve', {}).get('id', 'N/A')}")
                except Exception as e:
                    tqdm.write(f"[!] An unexpected error occurred while parsing a CVE: {e}")

            tqdm.write(f"[+] Loaded {len(self.cve_data)} CVE entries successfully")

        except json.JSONDecodeError as jde:
            tqdm.write(f"[!] Error decoding JSON from file {self.cve_db_path}: {jde}")
        except FileNotFoundError:
            tqdm.write(f"[!] CVE database file not found at {self.cve_db_path}")
        except Exception as e:
            tqdm.write(f"[!] An error occurred during database loading: {e}")

    def download_cve_database(self) -> bool:
        """Download latest NVD CVE database from NIST"""
        url = "https://nvd.nist.gov/feeds/json/cve/1.1/nvdcve-1.1-recent.json.gz"
        try:
            response = requests.get(url, stream=True)
            response.raise_for_status()

            os.makedirs(os.path.dirname(self.cve_db_path), exist_ok=True)

            with open(self.cve_db_path, 'wb') as f:
                with tqdm(
                        unit="B", unit_scale=True, unit_divisor=1024, miniters=1,
                        desc=f"Downloading {url.split('/')[-1]}", total=int(response.headers.get('content-length', 0))
                ) as t:
                    for chunk in response.iter_content(chunk_size=8192):
                        f.write(chunk)
                        t.update(len(chunk))
            return True
        except requests.exceptions.RequestException as e:
            tqdm.write(f"[!] Download failed: {e}")
            return False

    def check_cves(self, hostname: str, detected_technologies: List[str]) -> List[Dict[str, Any]]:
        """
        Check for CVEs related to the target hostname and detected technologies.

        :param hostname: The target URL/hostname
        :param detected_technologies: A list of technologies detected on the target.
        :return: A list of dictionaries, each representing a found CVE.
        """
        if not self.cve_data:
            tqdm.write("[!] CVE database is not loaded. Cannot perform checks.")
            return []

        found_cves = []
        parsed_url = urlparse(hostname)
        hostname_for_search = parsed_url.hostname or hostname.replace('http://', '').replace('https://', '')

        # Combine hostname with detected technologies for a broader search scope
        search_terms = {hostname_for_search.lower()}
        search_terms.update(set(t.lower() for t in detected_technologies))

        tqdm.write(f"[*] Searching for CVEs related to: {', '.join(search_terms)}")

        for cve_id, cve_info in tqdm(self.cve_data.items(), desc="Searching CVEs"):
            # Check if any of the search terms are present in the CVE's info
            if any(term in cve_info['description'].lower() for term in search_terms) or \
                    any(any(term in p.lower() for term in search_terms) for p in cve_info['affected_products']):
                found_cves.append({
                    "cve_id": cve_id,
                    "description": cve_info['description'],
                    "cvss_score": cve_info['cvss_score'],
                    "affected_products": cve_info['affected_products']
                })

        tqdm.write(f"[+] Found {len(found_cves)} potential CVEs.")
        return sorted(found_cves, key=lambda x: x['cvss_score'], reverse=True)