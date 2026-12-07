"""One JSON line per message. Both sides track the expected record number."""
import json
from pki_setup import encode
from aes_gcm import encrypt,decrypt

ADDRESS = ('127.0.0.1',5004)

def send(pipe,message):
    pipe.write(encode(message)+b'\n')
    pipe.flush()

def read(pipe):
    line = pipe.readline(32000)
    if not line:
        raise EOFError('Connection closed')
    if not line.endswith(b'\n'):
        raise ValueError('Invalid message size')
    return json.loads(line)

def handshake(A,B,cert):
    from controls import SUITE, INTERVAL
    return encode(['Legacy Bank M4', SUITE, INTERVAL,'client','server',A,B,cert])

def transaction(session,number,text):
    return encode(['payment','client',session.hex(),number,text])

def seal(pipe,key,session,number,message):
    nonce = number.to_bytes(12,'big')
    packet = encrypt(key,nonce,session+nonce,encode(message))
    send(pipe,packet.hex())
    print('Ciphertext sample',packet[:16].hex(),'| Tag',packet[-16:].hex())

def receive(pipe,key,session,number):
    nonce = number.to_bytes(12,'big')
    packet = bytes.fromhex(read(pipe))
    plain = decrypt(key,nonce,session+nonce,packet)
    return json.loads(plain)
