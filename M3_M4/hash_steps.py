INITIAL = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]
K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0xfc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x6ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]
MASK = 0xffffffff

def rotate(x,n):
    return ((x >> n) | (x << (32-n))) & MASK

def sha256(data):
    # 1. Pad to 512-bit blocks, ending with the original bit length.
    length = len(data)
    data += b'\x80' + bytes((55-length)%64) + (8*length).to_bytes(8,'big')
    state = INITIAL[:]
    for start in range(0,len(data),64):
        # 2. Expand sixteen 32-bit words to sixty-four.
        w = [int.from_bytes(data[i:i+4],'big') for i in range(start,start+64,4)]
        for i in range(16,64):
            x,y = w[i-15],w[i-2]
            s0 = rotate(x,7)^rotate(x,18)^(x>>3)
            s1 = rotate(y,17)^rotate(y,19)^(y>>10)
            w.append((w[i-16]+s0+w[i-7]+s1)&MASK)
        # 3. Compress each block in 64 rounds and update the digest.
        a,b,c,d,e,f,g,h = state
        for k,word in zip(K,w):
            choose = (e&f)^(~e&g)
            majority = (a&b)^(a&c)^(b&c)
            t1 = h+(rotate(e,6)^rotate(e,11)^rotate(e,25))+choose+k+word
            t2 = (rotate(a,2)^rotate(a,13)^rotate(a,22))+majority
            a,b,c,d,e,f,g,h = (t1+t2)&MASK,a,b,c,(d+t1)&MASK,e,f,g
        state = [(x+y)&MASK for x,y in zip(state,(a,b,c,d,e,f,g,h))]
    return b''.join(x.to_bytes(4,'big') for x in state)

def hmac32(key,data):
    padded = key + bytes(32)  # our keys are always 32 bytes
    inner = sha256(bytes(x^0x36 for x in padded)+data)
    return sha256(bytes(x^0x5c for x in padded)+inner)

def derive(shared, transcript):
    # HKDF extract, then expand one 32-byte block per direction.
    session = sha256(transcript)
    master = hmac32(session,shared)
    return session,hmac32(master,b'request\x01'),hmac32(master,b'reply\x01')
