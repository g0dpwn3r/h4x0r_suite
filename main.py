import os
import sys
import subprocess


def create_main_menu():
    print("\nWelcome to the Main Menu!")
    print("Please select a script to run:")
    print("1. Big ip Scraper finds every ip")
    print("2. Bugbounty scraper")
    print("3. Vun scanner")
    print("4. lookup whois")
    print("5. Finder is for subdomains")
    print("6. hidder hides your viruses")
    print("!Exit")

    while True:
        choice = input("\nEnter your choice (1-6): ")

        if choice == '1':
            args = input("Enter additional command-line arguments for Big Scraper (e.g., -f): ").strip()
            return 'inc/scraper.py', args
        elif choice == '2':
            args = input(
                "Enter additional command-line arguments for Bugbounty scraper (e.g., -d): ").strip()
            return 'inc/bugbounty.py', args
        elif choice == '3':
            args = input("Enter any initial command-line arguments for vun scanner (-u -o): ").strip()
            return 'inc/scanner.py', args
        elif choice == '4':
            args = input("Enter any initial command-line arguments for lookup whois (e.g., -t): ").strip()
            return 'inc/lookup.py', args
        elif choice == '5':
            args = input("Enter any initial command-line arguments for lookup whois (e.g., -d): ").strip()
            return 'inc/finder.py', args
        elif choice == '6':
            args = input("Enter any initial command-line arguments for hidder (e.g., exe_path output_loader --key): ").strip()
            return 'inc/hidder6.py', args

        else:
            print("\nExiting...")
            sys.exit(0)


if __name__ == '__main__':
    current_dir = os.path.dirname(os.path.abspath(__file__))
    if current_dir not in sys.path:
        sys.path.insert(0, current_dir)

    script_to_run, cli_args = create_main_menu()

    command = [sys.executable, os.path.join(current_dir, script_to_run)]
    if cli_args:
        command.extend(cli_args.split())  # Split arguments by space

    print(f"\n[*] Running command: {' '.join(command)}")
    try:
        # Execute the script as a subprocess
        # text=True decodes stdout/stderr as text; shell=False is safer
        subprocess.run(command, check=True)
    except FileNotFoundError:
        print(f"Error: Python interpreter or script '{script_to_run}' not found.")
        sys.exit(1)
    except subprocess.CalledProcessError as e:
        print(f"Error: Script '{script_to_run}' exited with non-zero status {e.returncode}.")
        print(f"Stderr: {e.stderr}")  # If text=True, e.stderr will be text
        sys.exit(1)
    except Exception as e:
        print(f"An unexpected error occurred during script execution: {e}")
        sys.exit(1)