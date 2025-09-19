import json
import os
from datetime import datetime
from typing import Dict, Any


class report_generator:
    def __init__(self, output_dir: str):
        self.output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)

    def save_results(self, hostname: str, results: Dict[str, Any]):
        """Save scan results to JSON file"""
        from urllib.parse import urlparse

        # Create safe filename
        parsed = urlparse(hostname)
        safe_hostname = (parsed.netloc or hostname).replace(':', '_').replace('/', '_')

        # Save detailed JSON results
        json_filename = os.path.join(self.output_dir, f"enhanced_scan_{safe_hostname}.json")
        with open(json_filename, 'w') as f:
            json.dump(results, f, indent=2, default=str)

        # Create human-readable summary
        summary_filename = os.path.join(self.output_dir, f"summary_{safe_hostname}.txt")
        with open(summary_filename, 'w') as f:
            f.write(f"Vulnerability Scan Report for {hostname}\n")
            f.write("=" * 50 + "\n")
            f.write(f"Scan Date: {results.get('timestamp', 'Unknown')}\n\n")

            # Open Ports
            open_ports = results.get('open_ports', [])
            f.write(f"Open Ports: {', '.join(map(str, open_ports))}\n\n")

            # CVE Vulnerabilities
            cve_vulns = results.get('cve_vulnerabilities', [])
            f.write(f"CVE Vulnerabilities Found: {len(cve_vulns)}\n")
            for vuln in cve_vulns[:10]:  # Show top 10
                f.write(
                    f"  - {vuln['cve_id']} (CVSS: {vuln['cvss_score']}) - {vuln.get('description', 'No description provided')}\n")
            if len(cve_vulns) > 10:
                f.write(f"  ... and {len(cve_vulns) - 10} more\n")
            f.write("\n")

            # Nuclei Vulnerabilities
            nuclei_vulns = results.get('nuclei_results', [])
            f.write(f"Nuclei Vulnerabilities Found: {len(nuclei_vulns)}\n")
            for vuln in nuclei_vulns[:5]:
                info = vuln.get('info', {})
                f.write(f"  - {info.get('name', 'Unknown')} ({info.get('severity', 'Unknown')})\n")
            f.write("\n")

            # OWASP Top 10 Checks (NEW SECTION)
            f.write("OWASP Top 10 Vulnerabilities\n")
            f.write("-" * 25 + "\n")

            xss_vulns = results.get('xss_vulnerabilities', [])
            if xss_vulns:
                f.write(f"XSS Vulnerabilities Found: {len(xss_vulns)}\n")
                for vuln in xss_vulns:
                    f.write(f"  - Possible XSS at {vuln['url']} with payload: {vuln['payload']}\n")
            else:
                f.write("XSS Vulnerabilities: None Found\n")

            sql_vulns = results.get('sql_injection_vulnerabilities', [])
            if sql_vulns:
                f.write(f"\nSQL Injection Vulnerabilities Found: {len(sql_vulns)}\n")
                for vuln in sql_vulns:
                    f.write(f"  - Possible SQLi at {vuln['url']} with payload: {vuln['payload']}\n")
            else:
                f.write("\nSQL Injection Vulnerabilities: None Found\n")

            security_headers = results.get('security_headers', {})
            f.write("\nSecurity Headers Check:\n")
            if security_headers.get('missing'):
                f.write(f"  [-] Missing Headers: {', '.join(security_headers['missing'])}\n")
            else:
                f.write("  [+] All expected headers are present.\n")
            f.write("\n")

            # Detected Technologies
            techs = results.get('detected_technologies', [])
            f.write(f"Detected Technologies: {', '.join(techs)}\n\n")

            # Directories Found
            dirs = results.get('directories', [])
            f.write(f"Directories Found: {len(dirs)}\n")
            for d in dirs:
                f.write(f"  - {d['url']} (Status: {d['status_code']})\n")