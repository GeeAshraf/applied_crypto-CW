# Applied Cryptography — Milestone 2
## DES-ECB Client–Server Encryption System

**Module:** KH6037CMD — Applied Cryptography  
**University:** Coventry University Egypt — The Knowledge Hub  
**Project:** Legacy Bank — Symmetric Transaction Encryption  
**Language:** Python 3

## 1. Project Overview

This project implements a symmetric encryption system for the Legacy Bank scenario as part of the KH6037CMD Applied Cryptography coursework.

The system demonstrates encrypted transaction communication between a client and server using TCP/IP sockets.

Following the coursework requirements, the implementation uses the **Data Encryption Standard (DES)** in **Electronic Codebook (ECB)** mode with a static, hardcoded 64-bit key.

The project also demonstrates the security weakness of ECB mode, where identical plaintext blocks produce identical ciphertext blocks.

## 2. Project Objectives

- Implement symmetric encryption using DES in ECB mode.
- Establish TCP/IP communication between a Python client and server.
- Use the same hardcoded 64-bit key for encryption and decryption.
- Encrypt transaction messages before transmission.
- Decrypt and display received transactions on the server.
- Demonstrate the repeated-block weakness of ECB mode.

## 3. Technologies Used

| Technology | Purpose |
|---|---|
| Python 3 | Programming language |
| PyCryptodome | DES encryption and decryption |
| DES | Symmetric block cipher |
| ECB | Block cipher operation mode |
| TCP/IP Sockets | Client–server communication |
| PKCS#7-style padding | Padding messages to the DES block size |

## 4. Project Files

```text
applied_crypto-CW/
│
├── client.py
├── server.py
├── des_ecb.py
└── README.md
```

**client.py** — Accepts a transaction message, encrypts it using DES-ECB, and sends the ciphertext to the server.

**server.py** — Listens for a TCP connection, receives encrypted transaction data, decrypts it, and displays the original message.

**des_ecb.py** — Contains the shared DES encryption and decryption functions and the ECB pattern demonstration.

## 5. Installation

### Requirements

- Python 3
- pip
- PyCryptodome

Install the required library:

```bash
python3 -m pip install pycryptodome
```

Clone the repository:

```bash
git clone https://github.com/GeeAshraf/applied_crypto-CW.git
cd applied_crypto-CW
```

## 6. Running the Application

### Step 1 — Start the Server

Open a terminal and execute:

```bash
python3 server.py
```

Expected output:

```text
Server is waiting for a client...
```

### Step 2 — Start the Client

Open another terminal in the same project directory:

```bash
python3 client.py
```

Enter a sample transaction:

```text
transfer 1000
```

### Step 3 — Encryption and Transmission

The client encrypts the message and sends it to the server.

Example client output:

```text
Original message: transfer 1000
Encrypted message: ae2e47e6cb1b52b96faa8660e07cc42a
Transaction sent to server.
```

### Step 4 — Server Decryption

The server receives the encrypted transaction and decrypts it using the shared key.

Example output:

```text
Encrypted transaction: ae2e47e6cb1b52b96faa8660e07cc42a
Decrypted transaction: transfer 1000
```

The client and server communicate through the loopback address `127.0.0.1` using TCP port `5001`.

## 7. ECB Pattern Demonstration

ECB mode encrypts each plaintext block independently.

When two plaintext blocks are identical and encrypted using the same key, the resulting ciphertext blocks are also identical.

Run:

```bash
python3 des_ecb.py
```

Enter:

```text
gannaahhgannaahh
```

Expected output:

```text
Original message: gannaahhgannaahh
Encrypted message: d10661a27b80bdddd10661a27b80bdddfeb959b7d4642fcb
Decrypted message: gannaahhgannaahh
First block: d10661a27b80bddd
Second block: d10661a27b80bddd
Blocks match: True
```

The first two plaintext blocks contain the same eight characters, `gannaahh`.

Therefore, both produce the same ciphertext:

```text
Block 1: d10661a27b80bddd
Block 2: d10661a27b80bddd
```

This demonstrates how ECB mode reveals repeated patterns in encrypted data.

The additional ciphertext block results from padding.

## 8. Security Limitations

This implementation is intended for educational purposes only.

DES-ECB has several security limitations:

- DES has an effective key length of only 56 bits.
- ECB reveals repeated plaintext patterns.
- The encryption key is hardcoded in the source code.
- The implementation does not provide message authentication or integrity verification.
- The demonstration uses localhost rather than a deployed mobile-to-mainframe connection.

**This implementation must not be used to protect real financial transactions.**

## 9. Future Improvements — Milestone 3

Milestone 3 will address the security weaknesses identified in this implementation.

Planned improvements include:

- Replacing DES-ECB with AES-256-GCM.
- Implementing ephemeral Diffie–Hellman key establishment.
- Introducing RSA digital signatures.
- Using PKI for identity verification.
- Providing authenticated encryption and improved key management.

## 10. References

1. [NIST — Data Encryption Standard (DES), FIPS 46-3](https://csrc.nist.gov/pubs/fips/46-3/final)
2. [NIST — Recommendation for Block Cipher Modes of Operation, SP 800-38A](https://doi.org/10.6028/NIST.SP.800-38A)
3. [PyCryptodome — Python Cryptographic Library](https://pypi.org/project/pycryptodome/)
4. [DES Encryption Python Example — BasselTech](https://downloads.basseltech.com/des_encryption.py)
5. [DES-ECB Python Example — GitHub](https://github.com/DioExtreme/DES-ECB-Python/blob/master/des.py)

## 11. Academic Information

**Module:** KH6037CMD — Applied Cryptography  
**Institution:** Coventry University Egypt — The Knowledge Hub  
**Academic Year:** 2026/2027  
**Milestone:** 2 — Symmetric Encryption

---

*Developed as an educational implementation for the KH6037CMD Applied Cryptography coursework.*
