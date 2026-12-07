"""Run once offline. These are simple CA-signed JSON certificates."""
from pathlib import Path
import json
import time
from common import rsa_keypair, rsa_sign, rsa_verify

folder = Path(__file__).parent / 'keys'

def encode(value):
    return json.dumps(value,sort_keys=True,separators=(',',':')).encode()

def load(name):
    return json.loads((folder/name).read_bytes())

def save(name,value):
    (folder/name).write_bytes(encode(value))

def check(cert, name, issuer):
    body, signature = cert
    if not rsa_verify(issuer,b'CERT'+encode(body),bytes.fromhex(signature)):
        raise ValueError('Invalid CA signature')
    if body['name'] != name or not body['start'] <= time.time() < body['end']:
        raise ValueError('Wrong identity or expired certificate')
    return body['key']

def root():
    cert = load('CA.cert')  # trusted local copy, never supplied by the peer
    return check(cert,'CA',cert[0]['key'])

if __name__ == '__main__':
    folder.mkdir(mode=0o700)  # refuse to overwrite existing trust
    for name in ('CA','server','client'):
        print('Generating RSA key for',name,flush=True)
        key = rsa_keypair()
        if name == 'CA':
            ca = key  # CA private key stays in memory during setup only
        else:
            save(name+'.private',key)
        now = int(time.time())
        public = dict(n=key['n'],e=key['e'])
        body = dict(name=name,key=public,start=now,end=now+365*86400)
        signature = rsa_sign(ca,b'CERT'+encode(body))
        save(name+'.cert',[body,signature.hex()])
    import audit
    audit.initialize()
    print('Ready.')
