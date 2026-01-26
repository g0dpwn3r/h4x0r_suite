# inc/cve_checker.py
import json
import gzip
import os
import re
from typing import Dict, List, Set, Any, Optional
from tqdm import tqdm
import requests
from urllib.parse import urlparse


class CVEChecker:
    def __init__(self, cve_db_path: str = "nvdcve-1.1-recent.json.gz"):
        self.cve_db_path = cve_db_path
        self.cve_data = {}
        self.load_cve_database()

    def _parse_cve_item_new_format(self, item: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Parses a single CVE item from the new NVD 2.0 format."""
        try:
            cve = item.get('cve', {})
            cve_id = cve.get('id')
            if not cve_id:
                return None

            description = ""
            if 'descriptions' in cve:
                for desc in cve['descriptions']:
                    if desc.get('lang') == 'en':
                        description = desc.get('value', '')
                        break

            affected_products = set()
            if 'configurations' in cve:
                for config in cve['configurations']:
                    if 'nodes' in config:
                        for node in config['nodes']:
                            if 'cpeMatch' in node:
                                for cpe_match in node['cpeMatch']:
                                    if cpe_match.get('vulnerable', True):
                                        affected_products.add(cpe_match.get('criteria', ''))

            cvss_score = 0.0
            if 'metrics' in cve:
                metrics = cve['metrics']
                if 'cvssMetricV31' in metrics and metrics['cvssMetricV31']:
                    cvss_score = metrics['cvssMetricV31'][0]['cvssData']['baseScore']
                elif 'cvssMetricV30' in metrics and metrics['cvssMetricV30']:
                    cvss_score = metrics['cvssMetricV30'][0]['cvssData']['baseScore']
                elif 'cvssMetricV2' in metrics and metrics['cvssMetricV2']:
                    cvss_score = metrics['cvssMetricV2'][0]['cvssData']['baseScore']

            return {
                "id": cve_id,
                "data": {
                    "description": description,
                    "affected_products": list(affected_products),
                    "cvss_score": cvss_score
                }
            }
        except (KeyError, IndexError) as e:
            tqdm.write(f"[!] Malformed new-format CVE entry, skipping. Error: {e}. Entry ID: {item.get('cve', {}).get('id', 'N/A')}")
            return None

    def _parse_cve_item_old_format(self, item: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Parses a single CVE item from the old NVD format."""
        try:
            cve_meta = item.get('cve', {}).get('CVE_data_meta', {})
            cve_id = cve_meta.get('ID')
            if not cve_id:
                return None

            description = ""
            if 'description' in item['cve'] and 'description_data' in item['cve']['description']:
                for desc in item['cve']['description']['description_data']:
                    if desc.get('lang') == 'en':
                        description = desc.get('value', '')
                        break

            affected_products = set()
            if 'configurations' in item and 'nodes' in item['configurations']:
                for node in item['configurations']['nodes']:
                    if 'cpe_match' in node:
                        for cpe_match in node['cpe_match']:
                            if cpe_match.get('vulnerable', True):
                                affected_products.add(cpe_match.get('cpe23Uri', ''))

            cvss_score = 0.0
            if 'impact' in item and 'baseMetricV3' in item['impact']:
                cvss_score = item['impact']['baseMetricV3']['cvssV3']['baseScore']
            elif 'impact' in item and 'baseMetricV2' in item['impact']:
                cvss_score = item['impact']['baseMetricV2']['cvssV2']['baseScore']

            return {
                "id": cve_id,
                "data": {
                    "description": description,
                    "affected_products": list(affected_products),
                    "cvss_score": cvss_score
                }
            }
        except (KeyError, IndexError) as e:
            tqdm.write(f"[!] Malformed old-format CVE entry, skipping. Error: {e}. Entry ID: {item.get('cve', {}).get('CVE_data_meta', {}).get('ID', 'N/A')}")
            return None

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
            open_func = gzip.open if self.cve_db_path.endswith('.gz') else open
            mode = 'rt' if self.cve_db_path.endswith('.gz') else 'r'
            with open_func(self.cve_db_path, mode, encoding='utf-8') as f:
                data = json.load(f)

            # Determine format and select the appropriate parser
            cve_items = []
            parser_func = None
            if 'CVE_Items' in data:
                cve_items = data['CVE_Items']
                parser_func = self._parse_cve_item_old_format
                tqdm.write("[*] Detected old NVD CVE format.")
            elif 'vulnerabilities' in data:
                cve_items = data['vulnerabilities']
                parser_func = self._parse_cve_item_new_format
                tqdm.write("[*] Detected new NVD 2.0 CVE format.")
            else:
                tqdm.write("[!] Unknown CVE database format. Cannot process.")
                return

            tqdm.write(f"[*] Processing {len(cve_items)} CVE entries...")

            for item in tqdm(cve_items, desc="Loading CVEs"):
                try:
                    parsed_cve = parser_func(item)
                    if parsed_cve:
                        self.cve_data[parsed_cve['id']] = parsed_cve['data']
                except Exception as e:
                    # Catch-all for unexpected errors within the loop for a single item
                    cve_id = item.get('cve', {}).get('id', 'N/A')
                    tqdm.write(f"[!] An unexpected error occurred while parsing CVE {cve_id}: {e}")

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

            # Ensure the directory for the database file exists
            db_dir = os.path.dirname(self.cve_db_path)
            if db_dir:
                os.makedirs(db_dir, exist_ok=True)

            with open(self.cve_db_path, 'wb') as f:
                with tqdm(
                        unit="B", unit_scale=True, unit_divisor=1024, miniters=1,
                        desc=f"Downloading to {self.cve_db_path}", total=int(response.headers.get('content-length', 0))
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