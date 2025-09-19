import socket
import random
import string
import time
import os
import argparse
import threading
import sys

# --- Platform-specific non-blocking input ---
# Try to import msvcrt for Windows
try:
    import msvcrt
    def _get_char_if_any():
        if msvcrt.kbhit():
            return msvcrt.getch().decode('utf-8')
        return None
except ImportError:
    # For Unix-like systems (Linux, macOS)
    try:
        import tty
        import termios
        def _get_char_if_any():
            fd = sys.stdin.fileno()
            old_settings = termios.tcgetattr(fd)
            try:
                tty.setcbreak(fd) # Set terminal to cbreak mode
                # Check if there's any input available
                import select
                if select.select([sys.stdin], [], [], 0) == ([sys.stdin], [], []):
                    return sys.stdin.read(1)
            finally:
                termios.tcsetattr(fd, termios.TCSADRAIN, old_settings) # Restore terminal settings
            return None
    except ImportError:
        # Fallback if neither msvcrt nor termios/tty/select is available
        print("Warning: Non-blocking input (pause/resume) not fully supported on this system.")
        print("Install 'msvcrt' on Windows or ensure 'termios' and 'tty' are available on Unix-like systems for full functionality.")
        def _get_char_if_any():
            return None # Cannot get non-blocking char

# --- HackerTools Class ---
class HackerTools:
    """
    A class for performing basic port scanning on random hostnames or specified IP addresses,
    and generating an HTML report, with pause/resume functionality.
    """

    def __init__(self, ports=None, output_filename="port_scan_report.html", timeout=1):
        # Default common ports (used if no specific ports and no --scan-all is given)
        self.default_ports = [
            20, 21, 22, 23, 25, 53, 80, 110, 139, 443, 445, 3306, 3389, 5900, 8080, 8443
        ]
        # Hardcoded TLD for random hostname generation
        self.random_hostname_tld = '.com' # TLD option removed, default to .com

        # Determine which ports to scan based on 'ports' argument
        self.ports_to_scan = ports if ports is not None else self.default_ports

        self.output_filename = output_filename
        self.connection_timeout = timeout
        self.all_scan_results = []
        self.scanned_targets = set()

        # Threading events for pause/quit control
        self._pause_event = threading.Event()
        self._quit_event = threading.Event()
        self._input_thread = None

        print(f"Initialized scanner with:")
        print(f"  Ports: {self.ports_to_scan} ({len(self.ports_to_scan)} ports)")
        print(f"  Output File: {self.output_filename}")
        print(f"  Connection Timeout: {self.connection_timeout}s")

    def generate_random_hostname(self, length=10):
        """Generates a random string that looks like a hostname with a hardcoded TLD."""
        random_chars = ''.join(random.choices(string.ascii_lowercase + string.digits, k=length))
        return f"{random_chars}{self.random_hostname_tld}" # Use hardcoded TLD

    def _get_target_ip(self, target):
        """
        Attempts to resolve a hostname to an IP address or returns the IP if already an IP.
        """
        try:
            ip_address = socket.gethostbyname(target)
            return ip_address
        except socket.gaierror:
            return None # Could not resolve

    def port_scan(self, target):
        """
        Performs a port scan on the given target (hostname or IP address).
        Returns a dictionary with port numbers as keys and their status as values.
        """
        results = {}
        if self._quit_event.is_set():
            return results

        print(f"\nScanning {target}...")

        ip_address = self._get_target_ip(target)
        if not ip_address:
            results['error'] = f"Could not resolve hostname/IP address: {target}"
            print(f"Error: {results['error']}")
            return results

        if ip_address == target:
            print(f"Target is IP: {target}")
        else:
            print(f"Resolved {target} to {ip_address}")

        for port in self.ports_to_scan:
            # Check for pause/quit signal during port scanning
            if self._quit_event.is_set():
                print(f"Quit signal received. Stopping scan for {target}.")
                return results
            if self._pause_event.is_set():
                print("\nScan Paused. Press 'r' to resume, 'q' to quit...")
                while self._pause_event.is_set() and not self._quit_event.is_set():
                    time.sleep(0.5) # Wait while paused
                if self._quit_event.is_set():
                    print(f"Quit signal received. Stopping scan for {target}.")
                    return results
                print("Resuming scan...")


            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.connection_timeout)
            try:
                result = sock.connect_ex((ip_address, port))
                if result == 0:
                    results[port] = "Open"
                    print(f"  Port {port}: Open")
                else:
                    results[port] = "Closed"
            except socket.timeout:
                results[port] = "Timeout/Filtered"
                print(f"  Port {port}: Timeout/Filtered")
            except Exception as e:
                results[port] = f"Error: {e}"
                print(f"  Port {port}: Error - {e}")
            finally:
                sock.close()
        return results

    def generate_html_report(self):
        """
        Generates an HTML report from the collected scan results and saves it to a file.
        """
        html_content = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Port Scan Report</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&display=swap" rel="stylesheet">
    <style>
        body {{
            font-family: 'Inter', sans-serif;
            background-color: #f0f4f8;
            color: #334155;
            line-height: 1.6;
            margin: 0;
            padding: 20px;
            display: flex;
            justify-content: center;
            min-height: 100vh;
        }}
        .container {{
            background-color: #ffffff;
            padding: 30px;
            border-radius: 12px;
            box-shadow: 0 10px 25px rgba(0, 0, 0, 0.1);
            max-width: 900px;
            width: 100%;
            border: 1px solid #e2e8f0;
        }}
        h1 {{
            color: #1e293b;
            text-align: center;
            margin-bottom: 30px;
            font-weight: 700;
            font-size: 2.5em;
            border-bottom: 2px solid #e2e8f0;
            padding-bottom: 15px;
        }}
        .scan-entry {{
            background-color: #f8fafc;
            border: 1px solid #e2e8f0;
            border-radius: 8px;
            padding: 20px;
            margin-bottom: 25px;
            box-shadow: 0 4px 10px rgba(0, 0, 0, 0.05);
        }}
        .scan-entry h2 {{
            color: #0f172a;
            margin-top: 0;
            font-size: 1.8em;
            border-bottom: 1px dashed #cbd5e1;
            padding-bottom: 10px;
            margin-bottom: 15px;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin-top: 15px;
        }}
        th, td {{
            padding: 12px 15px;
            text-align: left;
            border-bottom: 1px solid #e2e8f0;
        }}
        th {{
            background-color: #e2e8f0;
            color: #475569;
            font-weight: 600;
            text-transform: uppercase;
            font-size: 0.9em;
        }}
        td {{
            background-color: #ffffff;
        }}
        tr:nth-child(even) td {{
            background-color: #f8fafc;
        }}
        .status-open {{
            color: #10b981; /* Green */
            font-weight: 600;
        }}
        .status-closed {{
            color: #ef4444; /* Red */
        }}
        .status-timeout {{
            color: #fbbf24; /* Yellow */
        }}
        .status-error {{
            color: #dc2626; /* Darker Red */
            font-weight: 600;
        }}
        .no-results {{
            text-align: center;
            color: #64748b;
            padding: 20px;
            font-style: italic;
        }}
        .disclaimer {{
            background-color: #fffbeb;
            border-left: 5px solid #f59e0b;
            padding: 15px;
            margin-top: 30px;
            margin-bottom: 30px;
            border-radius: 8px;
            color: #b45309;
            font-size: 0.9em;
        }}
        .disclaimer strong {{
            color: #b45309;
        }}

        /* Responsive adjustments */
        @media (max-width: 768px) {{
            .container {{
                padding: 20px;
                margin: 10px;
            }}
            h1 {{
                font-size: 2em;
            }}
            .scan-entry h2 {{
                font-size: 1.5em;
            }}
            th, td {{
                padding: 10px 12px;
            }}
        }}
        @media (max-width: 480px) {{
            table, thead, tbody, th, td, tr {{
                display: block;
            }}
            thead tr {{
                position: absolute;
                top: -9999px;
                left: -9999px;
            }}
            tr {{ border: 1px solid #e2e8f0; margin-bottom: 15px; }}
            td {{
                border: none;
                border-bottom: 1px solid #eee;
                position: relative;
                padding-left: 50%;
                text-align: right;
            }}
            td:before {{
                position: absolute;
                top: 0px;
                left: 0;
                width: 45%;
                padding-left: 10px;
                white-space: nowrap;
                text-align: left;
                font-weight: bold;
                color: #475569;
                font-size: 0.9em;
            }}
            td:nth-of-type(1):before {{ content: "Port:"; }}
            td:nth-of-type(2):before {{ content: "Status:"; }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <h1>Port Scan Report</h1>
        <div class="disclaimer">
            <strong>Disclaimer:</strong> This report is generated by a tool for **educational and ethical testing purposes only**. Scanning networks without explicit permission is illegal and unethical. Randomly generated hostnames are highly unlikely to resolve to active, public servers.
        </div>
        """

        if not self.all_scan_results:
            html_content += """<p class="no-results">No scan results to display.</p>"""
        else:
            for entry in self.all_scan_results:
                target = entry['target']
                results = entry['results']
                html_content += f"""
        <div class="scan-entry">
            <h2>Target: {target}</h2>
            """
                if 'error' in results:
                    html_content += f"""<p class="status-error">Error: {results['error']}</p>"""
                elif not results:
                    html_content += """<p class="no-results">No ports scanned or no results found for this target.</p>"""
                else:
                    html_content += """
            <table>
                <thead>
                    <tr>
                        <th>Port</th>
                        <th>Status</th>
                    </tr>
                </thead>
                <tbody>
                    """
                    for port, status in results.items():
                        status_class = ""
                        if status == "Open":
                            status_class = "status-open"
                        elif status == "Closed":
                            status_class = "status-closed"
                        elif "Timeout" in status or "Filtered" in status:
                            status_class = "status-timeout"
                        elif "Error" in status:
                            status_class = "status-error"

                        html_content += f"""
                    <tr>
                        <td>{port}</td>
                        <td class="{status_class}">{status}</td>
                    </tr>
                        """
                    html_content += """
                </tbody>
            </table>
            """
                html_content += """
        </div>
            """

        html_content += """
    </div>
</body>
</html>
        """

        with open(self.output_filename, 'w', encoding='utf-8') as f:
            f.write(html_content)
        print(f"\nReport saved to {os.path.abspath(self.output_filename)}")

    def _input_listener_thread(self):
        """
        Runs in a separate thread to listen for 'p', 'r', 'q' commands.
        """
        print("\nPress 'p' to pause, 'r' to resume, 'q' to quit at any time...")
        while not self._quit_event.is_set():
            char = _get_char_if_any()
            if char:
                char = char.lower()
                if char == 'p':
                    if not self._pause_event.is_set():
                        self._pause_event.set()
                        print("\n--- Scan Paused --- (Press 'r' to resume, 'q' to quit)")
                elif char == 'r':
                    if self._pause_event.is_set():
                        self._pause_event.clear()
                        print("\n--- Scan Resumed ---")
                elif char == 'q':
                    print("\n--- Quit signal received. Finishing current task, then exiting ---")
                    self._quit_event.set()
                    self._pause_event.clear() # Clear pause if quitting while paused
            time.sleep(0.1) # Small delay to avoid busy-waiting

    def run_scan(self, num_hosts=0, target_ips=None):
        """
        Orchestrates the scanning process based on provided arguments.
        """
        print("\n--- Starting Port Scan ---")

        # Start the input listener thread
        self._input_thread = threading.Thread(target=self._input_listener_thread, daemon=True)
        self._input_thread.start()

        targets_to_scan = []

        if target_ips:
            for ip in target_ips:
                if ip and not ip.startswith('#'):
                    if ip not in self.scanned_targets:
                        targets_to_scan.append(ip)
                        self.scanned_targets.add(ip)
                    else:
                        print(f"Skipping duplicate target: {ip}")
            print(f"Adding {len(targets_to_scan)} specified IP(s) to scan queue.")

        if num_hosts > 0 and not targets_to_scan: # Only generate random if no specific IPs were added
            print(f"Generating {num_hosts} random hostnames to scan.")
            for _ in range(num_hosts):
                hostname = self.generate_random_hostname()
                if hostname not in self.scanned_targets:
                    targets_to_scan.append(hostname)
                    self.scanned_targets.add(hostname)
                else:
                    print(f"Skipping duplicate generated hostname: {hostname}")

        if not targets_to_scan:
            print("No targets specified or generated. Exiting.")
            self._quit_event.set()
            return

        for i, target in enumerate(targets_to_scan):
            if self._quit_event.is_set():
                print("Quit signal received. Exiting scan loop.")
                break

            if self._pause_event.is_set():
                print("\nScan Paused. Press 'r' to resume, 'q' to quit...")
                while self._pause_event.is_set() and not self._quit_event.is_set():
                    time.sleep(0.5)
                if self._quit_event.is_set():
                    print("Quit signal received. Exiting scan loop.")
                    break
                print("Resuming scan...")

            print(f"\n--- Processing Target {i+1}/{len(targets_to_scan)}: {target} ---")
            results = self.port_scan(target)
            self.all_scan_results.append({'target': target, 'results': results})
            time.sleep(0.5)

        print("\n--- Scan Complete ---")
        self._quit_event.set()
        self.generate_html_report()
        print("\nOpen the generated HTML file in your browser to view results.")

def parse_args():
    """Parses command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Python Port Scanner Tool for random hostnames, specific IPs, or IPs from a file.",
        formatter_class=argparse.RawTextHelpFormatter
    )

    parser.add_argument(
        '-n', '--num-hosts',
        type=int,
        default=0,
        help="Number of random hostnames to generate and scan.\n"
             "Ignored if --ips or --ip-file is provided."
    )
    # Create a mutually exclusive group for port scanning options
    group = parser.add_mutually_exclusive_group()

    group.add_argument(
        '-p', '--ports',
        type=str,
        help="Comma-separated list of ports to scan (e.g., '21,22,80,443,8080').\n"
             "If neither --ports nor --scan-all is specified, a list of common ports will be scanned."
    )
    group.add_argument(
        '--scan-all',
        action='store_true',
        help="Scan all 65535 TCP ports for each target.\n"
             "WARNING: This is extremely time-consuming (many hours per host) and resource-intensive."
    )

    parser.add_argument(
        '-o', '--output',
        type=str,
        default="port_scan_report.html",
        help="Name of the HTML output file (e.g., 'my_scan_results.html').\n"
             "Defaults to 'port_scan_report.html'."
    )
    parser.add_argument(
        '-i', '--ips',
        type=str,
        help="Comma-separated list of specific IP addresses to scan (e.g., '192.168.1.1,8.8.8.8,10.0.0.1').\n"
             "Overrides random hostname generation if provided."
    )
    parser.add_argument(
        '-f', '--ip-file',
        type=str,
        help="Path to a file containing a list of IP addresses (one IP per line) to scan.\n"
             "Overrides --num-hosts if provided, and adds to --ips if both are used."
    )

    args = parser.parse_args()

    processed_ports = None

    if args.scan_all:
        processed_ports = list(range(1, 65536))
        print("\nWARNING: --scan-all is enabled. This will attempt to scan all 65535 TCP ports per host, which is extremely time-consuming and resource-intensive.\n")
    elif args.ports:
        try:
            processed_ports = [int(p.strip()) for p in args.ports.split(',')]
            if not all(0 < p < 65536 for p in processed_ports):
                raise ValueError("Port numbers must be between 1 and 65535.")
        except ValueError as e:
            print(f"Error: Invalid ports provided. {e}")
            exit(1)

    # REMOVED: processed_tlds logic (no longer needed)
    # processed_tlds = None
    # if args.tlds:
    #     processed_tlds = [t.strip() if t.startswith('.') else f".{t.strip()}" for t in args.tlds.split(',')]

    processed_ips = []
    if args.ips:
        processed_ips.extend([ip.strip() for ip in args.ips.split(',')])

    if args.ip_file:
        try:
            with open(args.ip_file, 'r') as f:
                for line in f:
                    ip = line.strip()
                    if ip and not ip.startswith('#'):
                        processed_ips.append(ip)
            print(f"Loaded {len(processed_ips)} IP addresses from {args.ip_file}")
        except FileNotFoundError:
            print(f"Error: IP file '{args.ip_file}' not found.")
            exit(1)
        except Exception as e:
            print(f"Error reading IP file: {e}")
            exit(1)

    # Removed processed_tlds from return value
    return processed_ports, args.output, args.num_hosts, processed_ips


if __name__ == "__main__":
    print("Welcome to the Python Port Scanner Tool!")
    print("---------------------------------------")
    print("This tool can scan specific IPs from command line or file, or generate random hostnames.")
    print("Disclaimer: Use for educational/ethical purposes only. Do not use without permission.\n")

    # Unpack arguments without tlds_arg
    ports_arg, output_file_arg, num_hosts_arg, ips_arg = parse_args()

    if not ips_arg and num_hosts_arg == 0:
        print("Error: You must specify either --ips, --ip-file, or --num-hosts to define targets.")
        print("Use 'python your_script_name.py --help' for usage information.")
        exit(1)

    # Initialize HackerTools without tlds_arg
    scanner = HackerTools(
        ports=ports_arg,
        output_filename=output_file_arg
    )

    scanner.run_scan(num_hosts=num_hosts_arg, target_ips=ips_arg)
