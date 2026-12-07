import socket
from controls import SUITE, approve, update, evidence
from common import new_dh, shared, rsa_sign, rsa_verify
from hash_steps import derive
from pki_setup import root, check, load
from channel import ADDRESS, send, read, handshake, transaction, seal, receive

import audit

def run(pipe):
    approve(pipe,read(pipe))
    # 1. Load the only authorised client's certificate from local storage.
    client = check(load('client.cert'),'client',root())
    cert = load('server.cert')
    A = read(pipe)
    b,B = new_dh()

    # 2. Validate A and sign both shares to bind them to this connection.
    secret = shared(b,A)
    transcript = handshake(A,B,cert)
    signature = rsa_sign(load('server.private'),transcript)
    send(pipe,[B,cert,signature.hex()])

    # 3. Derive the same keys as Alice from A^b mod P.
    session,request,reply = derive(secret,transcript)
    del b,secret
    print('Session',session.hex()[:16])
    number = 1
    while True:
        request,reply = update(session,number,request,reply)
        # 4. Check the GCM tag, then verify the client's RSA signature.
        text,signature = receive(pipe,request,session,number)
        if type(text) is not str or not 1 <= len(text.strip()) <= 500:
            raise ValueError('Invalid payment')
        signed = transaction(session,number,text)
        if not rsa_verify(client,signed,bytes.fromhex(signature)):
            raise ValueError('Transaction signature failed')

        # 5. Simulate processing only after both checks pass.
        audit.append(session,number,text)
        evidence(session,number,request)
        print('Verified client. ACCEPTED',number,repr(text))
        seal(pipe,reply,session,number,f'ACCEPTED {number}')
        number += 1

if __name__ == '__main__':
    audit.verify()
    with socket.create_server(ADDRESS) as listener:
        print('Legacy Bank listening on',ADDRESS)
        while True:
            sock,address = listener.accept()
            with sock:
                sock.settimeout(900)
                try:
                    with sock.makefile('rwb') as pipe:
                        run(pipe)
                except EOFError:
                    print('Disconnected.')
                except Exception as error:
                    print('Rejected:',error)
