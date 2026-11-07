
from Crypto.Cipher import DES
from Crypto.Util.Padding import pad, unpad

KEY = b"12345678"


def encrypt_message(message):
    cipher = DES.new(KEY, DES.MODE_ECB)
    data = pad(message.encode("utf-8"), DES.block_size)
    return cipher.encrypt(data)


def decrypt_message(encrypted_data):
    cipher = DES.new(KEY, DES.MODE_ECB)
    data = cipher.decrypt(encrypted_data)
    return unpad(data, DES.block_size).decode("utf-8")


def show_ecb_pattern():
    message = input("Enter your plaintext: ")

    encrypted = encrypt_message(message)

    print("Original message:", message)
    print("Encrypted message:", encrypted.hex())
    print("Decrypted message:", decrypt_message(encrypted))

    if len(encrypted) >= 16:
        first_block = encrypted[:8]
        second_block = encrypted[8:16]

        print("First block:", first_block.hex())
        print("Second block:", second_block.hex())
        print("Blocks match:", first_block == second_block)


if __name__ == "__main__":
    show_ecb_pattern()
