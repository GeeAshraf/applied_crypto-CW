Legacy Bank | Milestones 3 and 4

Milestone 3: Signed DH handshake, certificates, signed payments and AES-256-GCM.
Milestone 4: Algorithm checks, key rotation and authenticated payment log.
Both use the same server and client on localhost port 5004.

Local coursework only. Use fake payments. Run from the parent directory.
Terminal A
python3 M3_M4/pki_setup.py   (once only, wait for Ready)
python3 M3_M4/server.py
Terminal B
python3 M3_M4/controls.py    (capture both rejections)
python3 M3_M4/client.py
Enter Transfer 100, Transfer 200, Transfer 300 on separate lines.
Capture each receipt, suite, session and key fingerprint. Enter /quit.
python3 M3_M4/audit.py
python3 M3_M4/audit.py --tamper
Capture each verification. Stop server with Control+C.
The trusted keys folder contains the secret and checkpoint. Never share it.
The log is plaintext. Checks run at startup, on payment and on demand.
A crash during append may require recovery. No background monitoring or external reporting.
Key updates use existing directional keys, without repeating DH.

Optional: python3 M3_M4/checks.py runs the cryptography checks after setup and adds four test payments.
