"""Run after setup. No TCP port needed."""
import socket
from concurrent.futures import ThreadPoolExecutor
import client
import server
from common import power, rsa_sign, rsa_verify, shared, P
from aes_gcm import encrypt, decrypt
from pki_setup import load, check, root
from hash_steps import sha256

def rejected(function,*args):
    try:
        function(*args)
    except ValueError:
        return
    raise AssertionError('Invalid input accepted')

assert power(19,6,23) == power(8,15,23) == 2
assert power(123,2753,3233) == 2746
assert power(2746,17,3233) == 123
assert P.bit_length() == 2048
rejected(shared,5,1)
assert sha256(b'abc').hex() == 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'

# Known AES-256-GCM answer. Zero key and nonce are for this test only.
key,nonce = bytes(32),bytes(12)
packet = encrypt(key,nonce,b'',bytes(16))
assert packet.hex() == 'cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919'
rejected(decrypt,key,nonce,b'changed',packet)
rejected(decrypt,key,nonce,b'',bytes([packet[0]^1])+packet[1:])
rejected(decrypt,key,nonce,b'',packet[:-1]+bytes([packet[-1]^1]))
rejected(decrypt,key,(1).to_bytes(12,'big'),b'',packet)

cert = load('server.cert')
public = check(cert,'server',root())
signature = rsa_sign(load('server.private'),b'DH')
assert not rsa_verify(public,b'changed DH',signature)
rejected(check,cert,'client',root())
cert[0]['end'] += 1
rejected(check,cert,'server',root())

def serve(sock):
    with sock, sock.makefile('rwb') as pipe:
        try:
            server.run(pipe)
        except EOFError:
            return

for _ in range(2):
    prompts = iter(['PAY 100','PAY 100','/quit'])
    client.input = lambda prompt: next(prompts)
    a,b = socket.socketpair()
    a.settimeout(10)
    b.settimeout(10)
    with ThreadPoolExecutor(1) as pool:
        task = pool.submit(serve,b)
        with a, a.makefile('rwb') as pipe:
            client.run(pipe)
        task.result()
print('All checks passed.')
