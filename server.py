
import socket
from des_ecb import decrypt_message

HOST = "127.0.0.1"
PORT = 5001

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
    server.bind((HOST, PORT))
    server.listen(1)
    print("Server is waiting for a client...")

    connection, address = server.accept()

    with connection:
        print("Connected to:", address)
        encrypted_data = bytearray()

        while True:
            part = connection.recv(4096)
            if not part:
                break
            encrypted_data.extend(part)

        if encrypted_data:
            print("Encrypted transaction:", encrypted_data.hex())

            try:
                message = decrypt_message(bytes(encrypted_data))
                print("Decrypted transaction:", message)
            except (ValueError, UnicodeDecodeError):
                print("Could not decrypt the transaction.")
