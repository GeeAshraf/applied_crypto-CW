
import socket
from des_ecb import encrypt_message

HOST = "127.0.0.1"
PORT = 5001

message = input("Enter transaction message: ")
encrypted_data = encrypt_message(message)

print("Original message:", message)
print("Encrypted message:", encrypted_data.hex())

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
    client.connect((HOST, PORT))
    client.sendall(encrypted_data)

print("Transaction sent to server.")
