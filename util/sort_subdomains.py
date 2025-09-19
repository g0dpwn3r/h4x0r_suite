import os
import sys
import argparse


def filter_and_sort_targets(input_file: str, output_file: str):
    """
    Reads a list of targets from an input file, filters out invalid
    wildcard patterns, and writes a sorted list of valid targets to
    an output file.
    """
    valid_targets = []
    skipped_count = 0

    try:
        with open(input_file, 'r', encoding='utf-8') as f:
            lines = f.readlines()
            print(f"[*] Reading {len(lines)} targets from '{input_file}'...")

            for line in lines:
                target = line.strip()
                if not target:
                    continue  # Skip empty lines

                # Filter out domains that start with a hyphen.
                if target.startswith('-'):
                    print(f"[-] Skipping invalid target starting with a hyphen: '{target}'")
                    skipped_count += 1
                    continue

                # Check if the target is a simple, single-level wildcard domain.
                # A valid wildcard should start with '*.', but not contain any other '*'.
                if target.startswith('*.') and target.count('*') == 1:
                    # Valid single-level wildcard, strip the '*' to get the root domain
                    root_domain = target.lstrip('*.').lstrip('http://').lstrip('https://').strip('/')
                    valid_targets.append(root_domain)
                elif '*' in target:
                    # Invalid, multi-level or improperly formatted wildcard.
                    # This is the type of target that causes the "unresolvable hostname" error.
                    print(f"[-] Skipping invalid wildcard target: '{target}'")
                    skipped_count += 1
                else:
                    # A standard, non-wildcard domain, which is always valid.
                    valid_targets.append(target)

            # Sort the valid targets alphabetically.
            valid_targets.sort()

            with open(output_file, 'w', encoding='utf-8') as out_f:
                for valid_target in valid_targets:
                    out_f.write(valid_target + '\n')

            print(f"\n[+] Successfully filtered and sorted targets.")
            print(f"[+] Total targets processed: {len(lines)}")
            print(f"[+] Valid targets found: {len(valid_targets)}")
            print(f"[+] Invalid targets skipped: {skipped_count}")
            print(f"[+] Cleaned list written to '{output_file}'")

    except FileNotFoundError:
        print(f"[-] Error: The file '{input_file}' was not found.")
        sys.exit(1)
    except Exception as e:
        print(f"[-] An unexpected error occurred: {e}")
        sys.exit(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Filter and sort a list of targets, skipping invalid wildcards.")
    parser.add_argument("-i", "--input-file", default="targets.txt",
                        help="Path to the input file containing a list of targets (default: targets.txt)")
    parser.add_argument("-o", "--output-file", default="cleaned_targets.txt",
                        help="Path to the output file to write the cleaned list (default: cleaned_targets.txt)")

    args = parser.parse_args()

    if os.path.exists(args.input_file):
        filter_and_sort_targets(args.input_file, args.output_file)
    else:
        print(f"[-] The required input file '{args.input_file}' does not exist.")
        print("Please create the file and populate it with your list of domains.")
