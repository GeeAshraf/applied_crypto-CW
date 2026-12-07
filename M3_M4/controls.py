from hash_steps import sha256, hmac32
from pki_setup import encode

SUITE = ['AES-256-GCM', 'SHA-256', 'DH', 'RSA-PKCS1-v1.5', 'HKDF-SHA256']
INTERVAL = 2

def approve(pipe, offer):
    from channel import send
    if offer != SUITE:
        reason = 'BLOCKED before key exchange: ' + ascii(offer)[:160]
        send(pipe, reason)
        raise ValueError(reason)
    send(pipe, SUITE)

def update(session, number, request, reply):
    # Both peers update just before payments 3, 5, 7... without resetting nonces.
    if number > 1 and (number-1) % INTERVAL == 0:
        context = encode(['M4 update', session.hex(), number])
        request = hmac32(request, b'request'+context)
        reply = hmac32(reply, b'reply'+context)
    return request, reply

def evidence(session, number, key):
    version = (number-1)//INTERVAL + 1
    if number == 1:
        print('Active suite:', ' | '.join(SUITE))
        print('Rotation interval:', INTERVAL, 'payments')
    elif (number-1) % INTERVAL == 0:
        print('KEY ROTATED | connection retained')
    print(f'Session {session.hex()[:16]} | payment {number} | key version {version}')
    print('Client -> server key fingerprint:', sha256(key).hex()[:24])

if __name__ == '__main__':
    import socket
    from channel import ADDRESS, send, read
    for slot, weak in enumerate(['DES', 'MD5']):
        offer = SUITE.copy()
        offer[slot] = weak
        with socket.create_connection(ADDRESS, timeout=10) as sock, sock.makefile('rwb') as pipe:
            send(pipe, offer)
            response = read(pipe)
            if response != 'BLOCKED before key exchange: ' + ascii(offer) or pipe.read(1):
                raise SystemExit('Policy test failed')
            print('Requested', weak, '| server closed connection')
            print(response)
