#!/usr/bin/python3
# Author: @payloadartist (original script base)
# Refactored by Gemini
# Data extracted from Chaos (by ProjectDiscovery)

"""
Bug Bounty Data Extractor for H4x0r Suite.
Extracts domain names and IP addresses from ProjectDiscovery's Chaos dataset.
"""

import argparse
import os
import requests
import zipfile
import ipaddress
from multiprocessing.pool import ThreadPool
import shutil

import config


class ChaosDataExtractor:
    """
    A class to extract domain names and IP addresses from ProjectDiscovery's Chaos dataset.
    Downloads zip files, extracts text files, consolidates, and deduplicates the data.
    """

    def __init__(self, output_directory=None, output_filename=None, processes=None):
        """
        Initialize the Chaos data extractor.

        Args:
            output_directory (str): Directory to save extracted data
            output_filename (str): Name of the output file
            processes (int): Number of processes for parallel processing
        """
        self.output_directory = output_directory or config.Config.BUGBOUNTY_OUTPUT_DIR
        self.output_filename = output_filename or 'all_targets.txt'
        self.processes = processes or config.Config.BUGBOUNTY_PROCESSES
        self.chaos_index_url = 'https://chaos-data.projectdiscovery.io/index.json'
        self.temp_zip_dir = 'temp_chaos_zips'
        self.temp_txt_dir = 'temp_chaos_txts'

        self.headers = {
            'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/87.0.4280.88 Safari/537.36',
            'accept': '*/*',
        }

        # Ensure temporary directories exist
        os.makedirs(self.temp_zip_dir, exist_ok=True)
        os.makedirs(self.temp_txt_dir, exist_ok=True)

    def _download_url(self, url: str, save_path: str, chunk_size: int = None) -> bool:
        """
        Downloads a file from a given URL.

        Args:
            url (str): URL to download from
            save_path (str): Path to save the file
            chunk_size (int): Size of chunks to download

        Returns:
            bool: True if download successful, False otherwise
        """
        chunk_size = chunk_size or config.Config.DOWNLOAD_CHUNK_SIZE
        try:
            r = requests.get(url, stream=True, headers=self.headers, timeout=config.Config.REQUEST_TIMEOUT)
            r.raise_for_status()
            with open(save_path, 'wb') as fd:
                for chunk in r.iter_content(chunk_size=chunk_size):
                    fd.write(chunk)
            return True
        except requests.exceptions.RequestException as e:
            print(f"[-] Error downloading {url}: {e}")
            return False

    def _zip_collect(self, data):
        """
        Downloads a zip file if 'bounty' is True, extracts it, and returns a list of extracted .txt files.
        Cleans up the downloaded zip file.
        """
        extracted_files = []
        if data.get('bounty') == True:  # Use .get() for safer dictionary access
            zip_name = data.get('name')
            if not zip_name:
                print("[-] Skipping zip: 'name' not found in data.")
                return []
            zip_url = data.get('URL')
            if not zip_url:
                print(f"[-] Skipping zip '{zip_name}': 'URL' not found in data.")
                return []

            zip_save_path = os.path.join(self.temp_zip_dir, f"{zip_name}.zip")
            extract_to_path = os.path.join(self.temp_txt_dir,
                                           zip_name)  # Extract to a sub-directory named after the zip

            print(f"[+] Downloading and extracting {zip_name}.zip...")
            if self._download_url(zip_url, zip_save_path):
                try:
                    os.makedirs(extract_to_path, exist_ok=True)  # Create destination directory
                    with zipfile.ZipFile(zip_save_path, 'r') as zip_ref:
                        zip_ref.extractall(extract_to_path)
                        # Collect paths of extracted text files
                        for root, _, files in os.walk(extract_to_path):
                            for file in files:
                                if file.endswith('.txt'):
                                    extracted_files.append(os.path.join(root, file))

                    os.remove(zip_save_path)  # Clean up zip file after extraction
                    print(f"[+] Extracted files from {zip_name}.zip")
                except zipfile.BadZipFile:
                    print(f"[-] Error: {zip_name}.zip is a bad zip file.")
                except Exception as e:
                    print(f"[-] Error extracting {zip_name}.zip: {e}")
        return extracted_files

    def _process_extracted_data(self):
        """
        Reads extracted text files, consolidates data, normalizes IP addresses,
        removes duplicates, and writes to the final output file.
        """
        unique_targets = set()
        print(f"[+] Consolidating and deduplicating data into {self.output_filename}...")

        all_txt_files = []
        for root, _, files in os.walk(self.temp_txt_dir):
            for file in files:
                if file.endswith('.txt'):
                    all_txt_files.append(os.path.join(root, file))

        for txt_file_path in all_txt_files:
            try:
                with open(txt_file_path, 'r', encoding=config.Config.FILE_ENCODING, errors=config.Config.FILE_ERRORS) as f:
                    for line in f:
                        target = line.strip()
                        if not target:
                            continue

                        try:
                            # Attempt to parse as an IP address
                            ip_obj = ipaddress.ip_address(target)
                            # If successful, add the canonical string representation
                            unique_targets.add(str(ip_obj))
                        except ValueError:
                            # If not a valid IP, treat as a domain/other string
                            unique_targets.add(target)

            except Exception as e:
                print(f"[-] Error reading file {txt_file_path}: {e}")

        # Ensure output directory exists
        os.makedirs(self.output_directory, exist_ok=True)
        output_path = os.path.join(self.output_directory, self.output_filename)

        with open(output_path, 'w', encoding=config.Config.FILE_ENCODING) as out_file:
            for target in sorted(list(unique_targets)):  # Sort for consistent output
                out_file.write(target + "\n")

        print("[+] Cleanup of temporary directories...")
        if os.path.exists(self.temp_zip_dir):
            shutil.rmtree(self.temp_zip_dir)
        if os.path.exists(self.temp_txt_dir):
            shutil.rmtree(self.temp_txt_dir)

        print("[+] Data extraction complete!")

    def run(self):
        """Main method to run the extraction process."""
        print("[+] Fetching Chaos dataset index...")
        try:
            response = requests.get(self.chaos_index_url, headers=self.headers)
            response.raise_for_status()
            chaos_data = response.json()
        except requests.exceptions.RequestException as e:
            print(f"[-] Error fetching Chaos index: {e}")
            return

        print(f"[+] Found {len(chaos_data)} datasets. Starting parallel download and extraction...")
        # Use ThreadPool to download and extract zip files in parallel
        with ThreadPool(processes=self.processes) as pool:
            # Flatten the list of lists into a single list of all extracted .txt files
            all_extracted_files_paths = [
                file_path for sublist in pool.map(self._zip_collect, chaos_data)
                for file_path in sublist
            ]

        self._process_extracted_data()


def add_arguments(parser: argparse.ArgumentParser):
    """Adds bug bounty tool arguments to the parser."""
    parser.add_argument(
        '-d', '--directory',
        default=config.Config.BUGBOUNTY_OUTPUT_DIR,
        help=f'Specify an output directory [Default: {config.Config.BUGBOUNTY_OUTPUT_DIR}]'
    )
    parser.add_argument(
        '-o', '--output',
        default='all_targets.txt',
        help='Specify an output file name [Default: all_targets.txt]'
    )
    parser.add_argument(
        '-c', '--processes',
        default=config.Config.BUGBOUNTY_PROCESSES,
        type=int,
        help=f'Specify number of processes for faster extraction [Default: {config.Config.BUGBOUNTY_PROCESSES}]'
    )

def run(args: argparse.Namespace):
    """Runs the bug bounty data extractor."""
    extractor = ChaosDataExtractor(
        output_directory=args.directory,
        output_filename=args.output,
        processes=args.processes
    )
    extractor.run()

if __name__ == '__main__':
    parser = argparse.ArgumentParser(
        description='Extracts domain names and IP addresses from ProjectDiscovery Chaos dataset.',
        formatter_class=argparse.RawTextHelpFormatter
    )
    add_arguments(parser)
    args = parser.parse_args()
    run(args)