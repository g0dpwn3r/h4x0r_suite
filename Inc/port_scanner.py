import socket
import utils
from urllib.parse import urlparse

from tqdm import tqdm



class port_scanner:

    def __init__(self, hostname: str, all_ports: bool = False):
        self.hostname = hostname
        self.all_ports = all_ports
        self.open_ports = []

    def _get_ports_to_scan(self) -> list[int]:
        """Determines the list of ports to scan based on configuration."""
        if self.all_ports:
            return list(range(1, 65536))
        return utils.utils.COMMON_PORTS

    def scan_ports(self) -> list[int]:
        """Performs a port scan on the target hostname."""
        tqdm.write(f"[*] Starting port scan for {self.hostname}")
        host = urlparse(self.hostname).hostname or self.hostname
        self.open_ports = []
        ports_to_scan = self._get_ports_to_scan()

        with tqdm(total=len(ports_to_scan), desc=f"Scanning ports for {host}", unit="port", leave=False) as pbar:
            for port in ports_to_scan:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.5)
                result = sock.connect_ex((host, port))
                if result == 0:
                    self.open_ports.append(port)
                    pbar.set_postfix_str(f"Found: {port}")
                sock.close()
                pbar.update(1)
        tqdm.write(f"[*] Open ports found: {self.open_ports}")
        return self.open_ports
