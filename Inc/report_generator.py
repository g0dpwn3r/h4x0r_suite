import json
import os
import re
from collections import defaultdict
from urllib.parse import urlparse

from tqdm import tqdm


class report_generator:
    def __init__(self, cve_db_path: str):
        self.cve_db = defaultdict(list)
    def __init__(self, output_dir: str):
        self.output_dir = output_dir
        if not os.path.exists(self.output_dir):
            os.makedirs(self.output_dir)

    def save_results(self, hostname: str, results: dict):
        """Saves scan results to a JSON file."""
        parsed = urlparse(hostname)
        netloc = parsed.netloc or parsed.path
        safe_name = re.sub(r'[^a-zA-Z0-9_.-]', '_', netloc)
        safe_name = safe_name[:200] if len(safe_name) > 200 else safe_name

        result_filename = os.path.join(self.output_dir, f"scan_results_{safe_name}.json")
        try:
            with open(result_filename, 'w') as f:
                json.dump(results, f, indent=4)
            tqdm.write(f"[*] Scan results saved to {result_filename}")
        except IOError as e:
            tqdm.write(f"[-] Error saving results to {result_filename}: {e}")