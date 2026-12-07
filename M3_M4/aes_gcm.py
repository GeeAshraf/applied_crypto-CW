"""AES-256 and GCM with 12-byte nonces and full 16-byte tags."""
from secrets import compare_digest

def xor(a,b):
    return bytes(x^y for x,y in zip(a,b))

def double(x):
    # Multiply by 2 in the AES byte field.
    return (x<<1) ^ (0x11b if x & 128 else 0)

# Fixed AES substitution table (FIPS 197).
S = bytes.fromhex("""
637c777bf26b6fc53001672bfed7ab76
ca82c97dfa5947f0add4a2af9ca472c0
b7fd9326363ff7cc34a5e5f171d83115
04c723c31896059a071280e2eb27b275
09832c1a1b6e5aa0523bd6b329e32f84
53d100ed20fcb15b6acbbe394a4c58cf
d0efaafb434d338545f9027f503c9fa8
51a3408f929d38f5bcb6da2110fff3d2
cd0c13ec5f974417c4a77e3d645d1973
60814fdc222a908846eeb814de5e0bdb
e0323a0a4906245cc2d3ac629195e479
e7c8376d8dd54ea96c56f4ea657aae08
ba78252e1ca6b4c6e8dd741f4bbd8b8a
703eb5664803f60e613557b986c11d9e
e1f8981169d98e949b1e87e9ce5528df
8ca1890dbfe6426841992d0fb054bb16
""")

def substitute(data):
    return bytes(S[x] for x in data)

def expand(key):
    if len(key) != 32:
        raise ValueError('Need a 256-bit key')
    words = [key[i:i+4] for i in range(0,32,4)]
    constant = 1
    for i in range(8,60):
        last = words[-1]
        if i%8 == 0:
            rotated = last[1:] + last[:1]
            last = xor(substitute(rotated),bytes([constant,0,0,0]))
            constant = double(constant)
        elif i%8 == 4:
            last = substitute(last)
        words.append(xor(words[i-8],last))
    return [b''.join(words[i:i+4]) for i in range(0,60,4)]

def shift_rows(state):
    # Each group of four consecutive bytes is a column.
    result = bytearray(16)
    for row in range(4):
        for col in range(4):
            source = (col+row)%4
            result[4*col+row] = state[4*source+row]
    return result

def mix_columns(state):
    result = bytearray()
    for i in range(0,16,4):
        column = state[i:i+4]
        for row in range(4):
            a,b,c,d = column[row:] + column[:row]
            result.append(double(a) ^ double(b) ^ b ^ c ^ d)
    return result

def aes(block,keys):
    state = xor(block,keys[0])           # Initial AddRoundKey
    for r in range(1,15):
        state = substitute(state)       # 1. SubBytes
        state = shift_rows(state)       # 2. ShiftRows
        if r < 14:
            state = mix_columns(state)  # 3. Skip in final round
        state = xor(state,keys[r])      # 4. AddRoundKey
    return state

def multiply(x,h):
    # GHASH multiplication in GF(2^128), one bit at a time.
    result = 0
    for bit in range(127,-1,-1):
        if (x >> bit) & 1:
            result ^= h
        low = h & 1
        h >>= 1
        if low:
            h ^= 0xe1 << 120
    return result

def pad(data):
    return data + bytes(-len(data)%16)

def tag(keys,nonce,aad,cipher):
    # Hash the metadata, ciphertext and their original bit lengths.
    h = int.from_bytes(aes(bytes(16),keys),'big')
    data = pad(aad) + pad(cipher)
    data += (8*len(aad)).to_bytes(8,'big')
    data += (8*len(cipher)).to_bytes(8,'big')
    total = 0
    for i in range(0,len(data),16):
        block = int.from_bytes(data[i:i+16],'big')
        total = multiply(total ^ block,h)
    mask = aes(nonce+b'\0\0\0\1',keys)
    return xor(mask,total.to_bytes(16,'big'))

def counter_mode(keys,nonce,data):
    output = bytearray()
    # Counter 1 masks the tag. Data starts at counter 2.
    for i in range(0,len(data),16):
        counter = 2 + i//16
        stream = aes(nonce+counter.to_bytes(4,'big'),keys)
        output.extend(xor(data[i:i+16],stream))
    return bytes(output)

def encrypt(key,nonce,aad,plain):
    if len(nonce) != 12:
        raise ValueError('Invalid nonce')
    keys = expand(key)
    cipher = counter_mode(keys,nonce,plain)
    return cipher + tag(keys,nonce,aad,cipher)

def decrypt(key,nonce,aad,packet):
    if len(nonce) != 12 or len(packet) < 16:
        raise ValueError('Invalid record')
    keys = expand(key)
    cipher, received = packet[:-16],packet[-16:]
    if not compare_digest(received,tag(keys,nonce,aad,cipher)):
        raise ValueError('Invalid GCM tag')
    return counter_mode(keys,nonce,cipher)
