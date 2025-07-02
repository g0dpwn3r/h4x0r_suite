import os
import json
import argparse


def clean_empty_json_files(folder_path):
    """
    Scans a folder for JSON files and deletes them if they contain only '[]'.

    Args:
        folder_path (str): The path to the folder to scan.
    """
    if not os.path.isdir(folder_path):
        print(f"Error: Folder '{folder_path}' does not exist or is not a directory.")
        return

    print(f"[*] Scanning folder: '{folder_path}' for empty JSON files...")

    deleted_count = 0
    skipped_count = 0

    for filename in os.listdir(folder_path):
        file_path = os.path.join(folder_path, filename)

        if os.path.isfile(file_path) and filename.lower().endswith('.json'):
            print(f"[*] Checking file: '{filename}'")
            try:
                with open(file_path, 'r', encoding='utf-8') as f:
                    content = json.load(f)

                if content == []:
                    os.remove(file_path)
                    print(f"[+] DELETED: '{filename}' (contained only '[]')")
                    deleted_count += 1
                else:
                    print(f"[-] SKIPPED: '{filename}' (not empty or not '[]')")
                    skipped_count += 1
            except json.JSONDecodeError:
                print(f"[-] SKIPPED: '{filename}' (invalid JSON format)")
                skipped_count += 1
            except Exception as e:
                print(f"[-] ERROR processing '{filename}': {e}")
                skipped_count += 1
        else:
            # print(f"[-] SKIPPED: '{filename}' (not a JSON file or not a regular file)")
            pass  # Keep output clean by not printing for non-JSON files or directories

    print(f"\n[SUMMARY]")
    print(f"Deleted {deleted_count} empty JSON files.")
    print(f"Skipped {skipped_count} other files.")
    print("[*] Scan complete.")


def main():
    parser = argparse.ArgumentParser(
        description="Scans a folder for JSON files and deletes those that contain only '[]'."
    )
    parser.add_argument(
        'folder_path',
        type=str,
        help='The path to the folder containing the JSON files to scan.'
    )

    args = parser.parse_args()
    clean_empty_json_files(args.folder_path)


if __name__ == "__main__":
    main()