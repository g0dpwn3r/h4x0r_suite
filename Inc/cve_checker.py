import datetime
import gzip
import json
import utils
import re
from collections import defaultdict
from urllib.parse import urlparse

import dns.resolver
from tqdm import tqdm


class cvs_checker:
    def __init__(self, cve_db_path: str):
        self.utils = utils.utils()
        self.cve_db_path = None
        self.cve_db = defaultdict(list)
        self._load_cve_db(cve_db_path)

    def _load_cve_db(self, path: str):
        """Loads the CVE database from a JSON or gzipped JSON file."""
        try:
            if path.endswith('.gz'):
                with gzip.open(path, 'rt', encoding='utf-8') as f:
                    data = json.load(f)
            else:
                with open(path, 'r', encoding='utf-8') as f:
                    data = json.load(f)

            tqdm.write(f"[*] Loaded CVE database from {path}")
            cve_items = data.get("CVE_Items", [])
            self.cve_db = {}  # Reset to a fresh dictionary

            # Load EOL data for PHP and MySQL from a predefined structure in the JSON
            eol_data = data.get("EOL_Data", {})
            self.cve_db["PHP_EOL"] = eol_data.get("PHP_EOL_VERSIONS", {})
            self.cve_db["MYSQL_EOL"] = eol_data.get("MYSQL_EOL_VERSIONS", {})

            for item in tqdm(cve_items, desc="Checking CVE database", leave=False):
                cve_id = item.get("cve", {}).get("CVE_data_meta", {}).get("ID", "")
                description = item.get("cve", {}).get("description", {}).get("description_data", [{}])[0].get("value",
                                                                                                              "")
                nodes = item.get("configurations", {}).get("nodes", [])

                for node in nodes:
                    for match in node.get("cpe_match", []):
                        cpe = match.get("cpe23Uri", "")
                        parts = cpe.split(":")
                        if len(parts) >= 6:
                            vendor = parts[3]
                            product = parts[4]
                            version = parts[5]
                            if vendor and product and version:
                                product_key = product.replace("_", " ").title()
                                key = f"{product_key} {version}"
                                cve_entry = {"id": cve_id, "description": description}

                                if key not in self.cve_db:
                                    self.cve_db[key] = []
                                self.cve_db[key].append(cve_entry)

        except FileNotFoundError:
            tqdm.write(f"[-] CVE database not found at {path}. CVE checks will be skipped.")
            self.cve_db = {}
        except json.JSONDecodeError as e:
            tqdm.write(f"[-] Error decoding CVE database from {path}: {e}. CVE checks will be skipped.")
            self.cve_db = {}
        except Exception as e:
            tqdm.write(
                f"[-] An unexpected error occurred while loading CVE DB from {path}: {e}. CVE checks will be skipped.")
            self.cve_db = {}

    def check_php_eol(self, version_str: str) -> dict | None:
        """Checks if a PHP version is End-of-Life."""
        major_minor = '.'.join(version_str.split('.')[:2])
        php_eol_data = self.cve_db.get("PHP_EOL")
        if php_eol_data and major_minor in tqdm(php_eol_data, desc="Checking for PHP EOL", leave=False):
            eol_info = php_eol_data[major_minor]
            eol_date = datetime.datetime.strptime(eol_info["eol_date"], "%Y-%m-%d").date()
            today = datetime.date.today()

            if today > eol_date:
                return {
                    "version": version_str,
                    "eol_date": eol_info["eol_date"],
                    "latest_version": eol_info["latest_version"],
                    "lts": eol_info["lts"],
                    "release_date": eol_info["release_date"],
                    "is_eol": True,
                }
        return None

    def check_mysql_eol(self, version_str: str) -> dict | None:
        """Checks if a MySQL version is End-of-Life."""
        version_short = ".".join(version_str.split(".")[:2])
        mysql_eol_data = self.cve_db.get("MYSQL_EOL")
        if mysql_eol_data and version_short in mysql_eol_data:
            eol_info = mysql_eol_data.get(version_short)
            if eol_info and eol_info["eol_date"]:  # Ensure eol_date exists
                eol_date = datetime.datetime.strptime(eol_info["eol_date"], "%Y-%m-%d").date()
                if datetime.date.today() > eol_date:
                    return {
                        "version": version_str,
                        "eol_date": eol_info["eol_date"],
                        "latest_version": eol_info["latest_version"],
                        "lts": eol_info["lts"],
                        "risk_level": eol_info["risk_level"],
                        "is_eol": True,
                    }
        return None

    def check_dns_records(self, domain: str) -> dict:
        """Checks various DNS record types for a domain."""
        record_types = ['A', 'AAAA', 'MX', 'NS', 'CNAME', 'SOA', 'TXT', 'PTR', 'SRV', 'NAPTR']
        dns_results = {}

        for rtype in tqdm(record_types, desc="Checking DNS records", leave=False):
            try:
                answers = dns.resolver.resolve(domain, rtype)
                dns_results[rtype] = [rdata.to_text().strip('"') for rdata in answers]
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
                dns_results[rtype] = []
            except Exception as e:
                dns_results[rtype] = [f"Error: {str(e)}"]

        formatted_results = {}
        for rtype, entries in dns_results.items():
            if entries:
                formatted_results[rtype] = "\n".join(entries)
            else:
                formatted_results[rtype] = "No records found"
        return formatted_results

    def check_cves_for_techs(self, detected_techs: set, open_ports: list, hostname: str) -> dict:
        """Checks for known CVEs based on detected technologies and open ports."""
        tqdm.write(f"[*] Checking for known CVEs based on detected technologies for {hostname}")
        matched_cves = defaultdict(list)
        eol_warnings = []
        exposed_services = []

        # Process technologies detected from HTTP headers, HTML, phpinfo etc.
        for tech in tqdm(detected_techs, desc="Checking CVEs for technologies", leave=False):
            tech_key = tech.replace("_", " ").title()  # Normalize for matching in cve_db

            # Check for specific EOL for PHP
            if tech.lower().startswith("php"):
                php_version_match = re.search(r"(\d+\.\d+\.\d+)", tech)
                if php_version_match:
                    php_version = php_version_match.group(1)
                    eol_data = self.check_php_eol(php_version)
                    if eol_data and eol_data["is_eol"]:
                        tqdm.write(f"[!] PHP version {php_version} is End-of-Life since {eol_data['eol_date']}")
                        eol_warnings.append({
                            "technology": "PHP",
                            "version": php_version,
                            "eol_date": eol_data["eol_date"],
                            "latest_version": eol_data["latest_version"],
                            "message": f"PHP {php_version} reached EOL on {eol_data['eol_date']}. Latest release: {eol_data['latest_version']}. LTS: {eol_data['lts']}"
                        })

            # Check general CVEs for detected tech
            for db_key in self.cve_db:
                if tech_key.lower() in db_key.lower():
                    matched_cves[db_key].extend(self.cve_db[db_key])

        # Process network services on open ports
        host_only = urlparse(hostname).hostname or hostname
        for port in open_ports:
            service = self.utils.PORT_SERVICE_MAP.get(port)
            if not service:
                continue

            banner = self.utils.grab_banner(host_only, port)
            tech_id = service
            version_info = ""

            if banner:
                # Attempt to extract version from banner
                match = re.search(rf"{service}\D*([\d.a-zA-Z\-]+)" , banner, re.IGNORECASE)
                if match:
                    version_info = match.group(1)
                    tech_id = f"{service} {version_info}"
                else:
                    tqdm.write(f"[!] Could not parse version from banner for {service} on port {port}: {banner}")

            tqdm.write(f"[+] Detected network service on port {port}: {tech_id}")
            detected_techs.add(tech_id)  # Add to overall detected_techs for CVE matching

            # Check for specific EOL for MySQL/MariaDB
            if service.lower() in ("mysql", "mariadb") and version_info:
                eol_result = self.check_mysql_eol(version_info)
                if eol_result and eol_result["is_eol"]:
                    tqdm.write(
                        f"[!] EOL detected for MySQL version {eol_result['version']}. End-of-life date: {eol_result['eol_date']}")
                    eol_warnings.append({
                        "technology": "MySQL",
                        "version": eol_result["version"],
                        "eol_date": eol_result["eol_date"],
                        "risk_level": eol_result["risk_level"],
                        "details": f"MySQL version {eol_result['version']} reached end-of-life on {eol_result['eol_date']}. Latest version: {eol_result['latest_version']}",
                    })

            # Log exposed services
            exposed_services.append({
                "service": service,
                "port": port,
                "banner": banner,
                "risk_level": "Informational",  # Default, can be upgraded based on service
                "description": f"{service} service exposed on port {port}. Banner: {banner.strip() if banner else 'No banner'}"
            })

        cve_vulnerabilities = []
        for tech_name, cves in matched_cves.items():
            tqdm.write(f"[!] Found CVEs for: {tech_name}")
            for cve in cves:
                tqdm.write(f"    - {cve['id']}: {cve['description']}")
                cve_vulnerabilities.append({
                    "technology": tech_name,
                    "id": cve["id"],
                    "description": cve["description"]
                })

        return {
            "cve_vulnerabilities": cve_vulnerabilities,
            "eol_warnings": eol_warnings,
            "exposed_services": exposed_services,
            "detected_technologies": list(detected_techs)
        }