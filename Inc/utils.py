# inc/utils.py
import datetime
import ipaddress
import socket
import re
from tqdm import tqdm
from urllib.parse import urlparse, unquote
from typing import Any # ADDED: Import Any from the typing module

import requests
import finder
import scanner


class utils:

    subdomains = []

    COMMON_PORTS = [
        20, 21,  # FTP
        22,  # SSH
        23,  # Telnet
        25, 587,  # SMTP
        53,  # DNS
        67, 68,  # DHCP
        69,  # TFTP
        80, 8080, 8000,  # HTTP variants
        110, 995,  # POP3
        139, 445,  # SMB
        143, 993,  # IMAP
        161, 162,  # SNMP
        389, 636,  # LDAP
        443, 8443,  # HTTPS
        3306,  # MySQL
        3389,  # RDP
        5432,  # PostgreSQL
        5900,  # VNC
        6379,  # Redis
        8081, 8888  # Alternate web services
    ]

    PORT_SERVICE_MAP = {
        20: "FTP-Data", 21: "FTP", 22: "OpenSSH", 23: "Telnet", 25: "Postfix",
        53: "DNS (Bind/Unbound)", 67: "DHCP Server", 68: "DHCP Client", 69: "TFTP",
        80: "Apache", 110: "POP3", 111: "RPCBind/Portmap", 123: "NTP", 135: "MS-RPC",
        137: "NetBIOS Name Service", 138: "NetBIOS Datagram", 139: "NetBIOS Session (SMB)",
        143: "IMAP", 161: "SNMP", 162: "SNMP Trap", 179: "BGP", 389: "OpenLDAP",
        443: "Apache HTTPS", 445: "SMB/CIFS (Samba)", 465: "SMTPS", 514: "Syslog",
        515: "LPD (Line Printer Daemon)", 520: "RIP", 587: "SMTP Submission",
        631: "IPP (CUPS Printing)", 993: "IMAPS", 995: "POP3S", 1080: "SOCKS Proxy",
        1433: "MSSQL", 1521: "Oracle DB", 1723: "PPTP VPN", 2049: "NFS", 2181: "Zookeeper",
        2375: "Docker API (no TLS)", 2376: "Docker API (TLS)", 2483: "Oracle DB (TCP)",
        2484: "Oracle DB (SSL)", 3306: "MySQL", 3389: "RDP", 3690: "Subversion (SVN)",
        4369: "Erlang Port Mapper", 5000: "Flask/Docker Registry", 5001: "Unifi Controller",
        5432: "PostgreSQL", 5631: "PCAnywhere Data", 5632: "PCAnywhere Status",
        5900: "VNC", 5984: "CouchDB", 6379: "Redis", 6667: "IRC", 7001: "WebLogic Admin",
        7002: "WebLogic SSL", 8080: "Tomcat/Jetty", 8081: "JBoss/Tomcat Alt",
        8443: "HTTPS Alt (Tomcat/WebLogic)", 8888: "Jupyter Notebook", 9000: "PHP-FPM",
        9200: "Elasticsearch", 9300: "Elasticsearch Transport", 11211: "Memcached",
        27017: "MongoDB", 50070: "Hadoop NameNode UI", 50075: "Hadoop DataNode UI",
        61616: "ActiveMQ",
        62078: "iOS sync port"
    }



    @staticmethod
    def normalize_url(url: str) -> str:
        """Ensures the URL has a scheme, defaulting to http if missing."""
        if not urlparse(url).scheme:
            url = "http://" + url
        return url

    @staticmethod
    def sanitize_hostname(raw_host: str) -> str | None:
        # Verwijder wildcard(s) en valideer host
        if '*' in raw_host:
            parts = raw_host.replace('*.', '').split('.')
            if len(parts) >= 2:
                return '.'.join(parts[-3:])  # bijvoorbeeld: e1-np.dl.playstation.net
            else:
                return None
        return raw_host

    @staticmethod
    def is_wildcard(domain: str) -> bool:
        """Checks if a domain string represents a wildcard."""
        domain = unquote(domain)
        return domain.startswith("*.") or "%2a" in domain.lower() or re.match(r'^\*+(\.\*+)*\..+', domain)

    @staticmethod
    def sanitize_domain(domain: str) -> str:
        """Sanitizes a domain string, handling IP addresses and extracting base domain."""
        domain = unquote(domain)
        try:
            ipaddress.ip_address(domain)
            return domain
        except ValueError:
            parts = domain.split(".")
            if len(parts) >= 2:
                return ".".join(parts[-2:])
            return domain

    @staticmethod
    def resolve_hostname(host: str) -> bool:
        """
        Resolves a hostname to an IP address.
        This method should ONLY perform the basic resolution check.
        The logic for wildcard expansion and recursive scanning belongs in WebVulnerabilityScanner.resolve().
        """
        try:
            find = finder.finder()
            if utils.is_wildcard(host):
                host = utils.sanitize_domain(host)
                utils.subdomains = find.find_subdomains(host)
                if utils.subdomains:
                    socket.gethostbyname(host)
                    return True
                else:
                    return False
            else:
                host = utils.sanitize_hostname(host)
                socket.gethostbyname(host)
                return True
        except socket.error as e:
            tqdm.write(f"[-] Error resolving {host}: {e}")
            return False

    @staticmethod
    def perform_http_request(url: str, method: str = 'GET', data: Any = None,
                             headers: dict = None, params: dict = None) -> requests.Response | None:
        """Performs an HTTP request and returns the response."""
        try:
            url = utils.sanitize_hostname(url)
            if method == 'GET':
                response = requests.get(url, params=params, headers=headers, timeout=5, allow_redirects=False)
                response.raise_for_status()
                return response
            elif method == 'POST':
                response = requests.post(url, data=data, headers=headers, timeout=5, allow_redirects=False)
                response.raise_for_status()
                return response
            else:
                return None
        except requests.exceptions.RequestException:
            return None

    @staticmethod
    def grab_banner(host: str, port: int) -> str | None:
        """Grabs the banner from a given host and port."""
        try:
            with socket.create_connection((host, port), timeout=2) as sock:
                sock.settimeout(2)
                banner = b""
                while True:
                    try:
                        data = sock.recv(1024)
                        if not data:
                            break
                        banner += data
                    except socket.timeout:
                        break
                return banner.decode(errors="ignore").strip()
        except:
            return None

    @staticmethod
    def get_current_time() -> str:
        """Returns the current time in ISO format."""
        return datetime.datetime.now().isoformat()

