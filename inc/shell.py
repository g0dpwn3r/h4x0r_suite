import argparse
import socket
import sys

class Shell:
    """
    A simple shell to listen for a remote connection.
    """

    def __init__(self, host, port):
        self.host = host
        self.port = port
        self.master = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            print(f"[*] Starting shell listener on {self.host}:{self.port}...")
            self.master.bind((self.host, self.port))
            self.master.listen(1)
            print("[+] Listening for incoming connections...")
            self.slave, address = self.master.accept()
            print(f"[+] Connection established with {address[0]}:{address[1]}")
        except socket.error as e:
            print(f"[!] Socket error: {e}")
            sys.exit(1)

    def interactive_shell(self):
        """
        Handles the interactive command-line loop.
        """
        while True:
            try:
                command = input(f"> ").strip()
                if not command:
                    continue

                self.slave.send(command.encode())

                if command.lower() == "exit":
                    print("[*] Exiting shell.")
                    break

                response = self.slave.recv(4096).decode('utf-8', 'ignore')
                print(response)

            except KeyboardInterrupt:
                print("\n[*] User interrupted. Exiting shell.")
                self.slave.send(b"exit")
                break
            except (socket.error, ConnectionResetError) as e:
                print(f"[!] Connection lost: {e}")
                break
            except Exception as e:
                print(f"[!] An unexpected error occurred: {e}")

        self.slave.close()
        self.master.close()

def add_arguments(parser: argparse.ArgumentParser):
    """
    Adds shell listener tool arguments to the parser.
    """
    parser.add_argument('-ip', '--ip',
                        type=str,
                        required=True,
                        help="Host address for the shell to listen to"
                        )
    parser.add_argument('-p', '--port',
                        type=int,
                        required=True,
                        help="Port number for the shell to listen to")


def run(args: argparse.Namespace):
    """Runs the shell listener tool."""
    shell_instance = Shell(args.ip, args.port)
    shell_instance.interactive_shell()


def main():
    """Main function to parse arguments and start the shell."""
    parser = argparse.ArgumentParser(description="A tool that listens for a remote shell")
    add_arguments(parser)
    args = parser.parse_args()
    run(args)


if __name__ == "__main__":
    main()
