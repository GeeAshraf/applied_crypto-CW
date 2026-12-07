Legacy Bank — Applied Cryptography
KH6037CMD · Coventry University Egypt, The Knowledge Hub

Legacy Bank is a Python coursework project that follows a simulated payment from client to server. It starts with a fixed-key DES-ECB tunnel and upgrades the connection to authenticate the bank, verify who signed each payment, encrypt the traffic and detect changes to saved records. Use fictional payment text such as Ganna100 when running it locally.
How a payment works
1. The client and server agree on the allowed algorithms and exchange fresh Diffie–Hellman (DH) public values. The server signs the handshake with its RSA private key. The client checks the bank certificate against its trusted certificate authority and verifies the signature.
2. Both sides calculate the DH shared secret and use HKDF-SHA-256 to derive two AES keys, one for requests and one for replies.
3. The client signs the payment text, session ID and transaction number, then sends the signed payment through AES-256-GCM. The server checks the authentication tag and client signature before recording the payment and returning an encrypted receipt.
4. After every two payments, both sides update their traffic keys using HMAC-SHA256. The session ID stays the same. A key fingerprint in the terminal lets you see when rotation occurs.
5. The audit tool checks the saved payments against an HMAC-SHA256 chain and a trusted checkpoint. The payment log contains plaintext test data. The chain protects its integrity.
Run the complete system
Use Python 3 and open two terminals at the repository root. The combined implementation uses the Python standard library.

Terminal 1 — set up a fresh checkout once
python3 M3_M4/pki_setup.py
Wait for Ready. This creates local certificates, keys, an audit checkpoint and an empty payment log. On later runs, go straight to the server command. Keep the generated keys private.

Terminal 1 — start the bank server
python3 M3_M4/server.py
Leave it listening on 127.0.0.1:5004.

Terminal 2 — check the algorithm policy and connect
python3 M3_M4/controls.py
python3 M3_M4/client.py
The first command requests DES and MD5 in turn. The server rejects each request before key exchange. The second command starts a client using the approved algorithms. Enter these lines one at a time at the transaction prompt.
Ganna100
Ganna200
Ganna300
/quit
The first two payments use key version 1. The third shows KEY ROTATED, key version 2, a different fingerprint and ACCEPTED 3 in the same session. After /quit, the server waits for another client. Press Control+C in Terminal 1 to stop it.
Check the payment history
Run these commands at the shell prompt in Terminal 2.
python3 M3_M4/audit.py
python3 M3_M4/audit.py --tamper
The first command verifies the original log. With the sample payments above, the second command changes Ganna100 to Ganna900 in a temporary copy. The verifier identifies the altered record, then rechecks the original. Record numbers accumulate across sessions.

For the cryptographic self-tests, run python3 M3_M4/checks.py after setup. The tests cover known cryptographic results, rejection of altered inputs and client–server exchanges. They add four test payments to the local log.
Reproduce the original ECB weakness
The original DES example uses PyCryptodome. From the repository root, install it in a virtual environment and run the block comparison.
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install pycryptodome
python3 des_ecb.py
Enter ABCDEFGHABCDEFGH. The first two eight-byte blocks contain identical text. DES-ECB encrypts them to identical ciphertext blocks under the fixed key, and the program prints Blocks match: True. To try the original TCP exchange, run python3 server.py and python3 client.py in separate terminals using the same virtual environment. They communicate on port 5001.
Where the code lives
Location	Purpose
Root-level client.py, server.py and des_ecb.py	Original DES-ECB tunnel and repeated-block example
M3/	Earlier signed-handshake implementation
M3_M4/client.py and server.py	Client and bank server for the complete system
M3_M4/pki_setup.py and common.py	Certificate setup and verification, DH calculations and RSA signatures
M3_M4/hash_steps.py, aes_gcm.py and channel.py	Key derivation, authenticated encryption and message exchange
M3_M4/controls.py, audit.py and checks.py	Algorithm policy, key rotation, log verification and self-tests
