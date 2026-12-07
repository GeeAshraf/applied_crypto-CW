"""Authenticate exact log bytes. The keys directory is trusted."""
import json
import os
import secrets
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from hash_steps import hmac32
from pki_setup import encode, folder

LOG = folder.parent / 'payments.jsonl'
KEY = folder / 'audit.key'
HEAD = folder / 'audit.head'
ZERO = bytes(32)

def initialize():
    LOG.touch(mode=0o600, exist_ok=False)
    KEY.write_bytes(secrets.token_bytes(32))
    HEAD.write_bytes(ZERO)

def verify(path=LOG):
    previous = ZERO
    count = 0
    key = KEY.read_bytes()
    if len(key) != 32:
        raise ValueError('ALERT: invalid log key')
    with path.open('rb') as f:
        for count, line in enumerate(f, 1):
            try:
                record, stored = json.loads(line)
            except (ValueError, TypeError):
                raise ValueError(f'ALERT: malformed record {count}')
            previous = hmac32(key, previous + encode(record))
            expected = encode([record, previous.hex()]) + b'\n'
            if not secrets.compare_digest(line, expected):
                raise ValueError(f'ALERT: record {count} failed HMAC-SHA256 verification')
    if not secrets.compare_digest(previous, HEAD.read_bytes()):
        raise ValueError('ALERT: log end differs from trusted checkpoint')
    return count, previous

def append(session, number, text):
    count, previous = verify()
    record = [count+1, session.hex(), number, text]
    tag = hmac32(KEY.read_bytes(), previous + encode(record))
    with LOG.open('ab') as f:
        f.write(encode([record, tag.hex()]) + b'\n')
        f.flush()
        os.fsync(f.fileno())
    HEAD.write_bytes(tag)
    verify()

def inspect():
    count, head = verify()
    print(f'{LOG.name} | PASS | {count} records | HMAC-SHA256 chain + checkpoint')
    print('Checkpoint:', head.hex()[:24])
    if not count:
        raise SystemExit('Send payments first.')
    for line in LOG.read_bytes().splitlines()[-3:]:
        (index, session, number, payment), _ = json.loads(line)
        print(f'Record {index} | session {session[:16]} | payment {number} | {ascii(payment)}')
    if sys.argv[1:] == ['--tamper']:
        lines = LOG.read_bytes().splitlines(keepends=True)
        i = next((i for i in reversed(range(count)) if '100' in json.loads(lines[i])[0][3]),count-1)
        record, tag = json.loads(lines[i])
        old = record[3]
        record[3] = old.replace('100','900',1) if '100' in old else old+' edited'
        lines[i] = encode([record,tag])+b'\n'
        with TemporaryDirectory() as tmp:
            copy = Path(tmp)/'test-copy.jsonl'
            copy.write_bytes(b''.join(lines))
            print(f'{copy.name} | record {i+1} | {ascii(old)} -> {ascii(record[3])}')
            try:
                verify(copy)
            except ValueError as error:
                print(error)
            else:
                raise SystemExit('FAILED: change went undetected')
        if verify() != (count, head):
            raise SystemExit('Original changed during test')
        print('Original rechecked | PASS | unchanged')

if __name__ == '__main__':
    try:
        inspect()
    except (ValueError, OSError) as error:
        raise SystemExit(f'Integrity check failed: {error}')
