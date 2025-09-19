import socket
from concurrent.futures import ThreadPoolExecutor
from typing import List
from tqdm import tqdm


class port_scanner:
    def __init__(self, hostname: str, all_ports: bool = False):
        self.hostname = hostname
        self.all_ports = all_ports
        self.common_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995, 1433, 3306, 3389, 5432, 5900, 6379, 27017]

    def scan_port(self, port: int) -> bool:
        """Scan a single port"""
        try:
            from urllib.parse import urlparse
            parsed = urlparse(self.hostname)
            host = parsed.hostname or self.hostname.replace('http://', '').replace('https://', '')

            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(3)
            result = sock.connect_ex((host, port))
            sock.close()
            return result == 0
        except:
            return False

    def scan_ports(self) -> List[int]:
        """Scan ports and return list of open ports"""
        open_ports = []
        ports_to_scan = range(1, 65536) if self.all_ports else self.common_ports

        with ThreadPoolExecutor(max_workers=50) as executor:
            futures = {executor.submit(self.scan_port, port): port for port in ports_to_scan}

            for future in tqdm(futures, desc="Scanning ports"):
                port = futures[future]
                if future.result():
                    open_ports.append(port)
                    tqdm.write(f"[+] Port {port} is open")

        return open_ports
