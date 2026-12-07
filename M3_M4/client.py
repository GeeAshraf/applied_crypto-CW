import socket
from controls import SUITE, approve, update, evidence
from common import new_dh, shared, rsa_sign, rsa_verify
from hash_steps import derive
from pki_setup import root, check, load
from channel import ADDRESS, send, read, handshake, transaction, seal, receive

def run(pipe):
    send(pipe,SUITE)
    if read(pipe) != SUITE:
        raise ValueError('Suite rejected')
    # 1. Create Alice's fresh DH share and send only A.
    a,A = new_dh()
    send(pipe,A)
    B,cert,signature = read(pipe)

    # 2. Trust the server key only after checking its certificate.
    server = check(cert,'server',root())
    transcript = handshake(A,B,cert)
    if not rsa_verify(server,transcript,bytes.fromhex(signature)):
        raise ValueError('Server DH signature failed')
    print('Verified server certificate and DH signature.')

    # 3. Calculate B^a mod P, then derive two AES keys.
    session,request,reply = derive(shared(a,B),transcript)
    del a
    print('Session',session.hex()[:16])
    private = load('client.private')
    number = 1
    while True:
        text = input('Transaction (/quit to stop) > ').strip()
        if text == '/quit':
            return
        if not 1 <= len(text) <= 500:
            print('Enter 1 to 500 characters.')
            continue

        request,reply = update(session,number,request,reply)
        # 4. Sign this payment, encrypt it and authenticate the reply.
        signed = transaction(session,number,text)
        signature = rsa_sign(private,signed)
        seal(pipe,request,session,number,[text,signature.hex()])
        receipt = receive(pipe,reply,session,number)
        if receipt != f'ACCEPTED {number}':
            raise ValueError('Unexpected receipt')
        evidence(session,number,request)
        print(receipt)
        number += 1

if __name__ == '__main__':
    try:
        with socket.create_connection(ADDRESS,timeout=20) as sock:
            with sock.makefile('rwb') as pipe:
                run(pipe)
    except Exception as error:
        print('Stopped:',error)
