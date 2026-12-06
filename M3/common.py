import secrets
from hash_steps import sha256

# RFC 3526 group 14, generator 2.
P = int(
    "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74"
    "020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f1437"
    "4fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed"
    "ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf05"
    "98da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb"
    "9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3b"
    "e39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf695581718"
    "3995497cea956ae515d2261898fa051015728e5a8aacaa68ffffffffffffffff"
    ,16)

def power(base, exponent, modulus, trace=False):
    """Read binary digits left to right. Square each time, multiply for 1."""
    answer = 1
    for digit in bin(exponent)[2:]:
        old = answer
        answer = answer * answer % modulus
        if digit == '1':
            answer = answer * base % modulus
        if trace:
            factor = f' * {base}' if digit == '1' else ''
            print(f'  ({old}²{factor}) mod {modulus} = {answer}')
    return answer

def new_dh():
    private = 2 + secrets.randbelow((P-1)//2 - 2)
    public = power(2, private, P)
    return private, public

def shared(private, peer):
    if type(peer) is not int or not 2 <= peer <= P-2:
        raise ValueError('Invalid DH public number')
    if power(peer, (P-1)//2, P) != 1:
        raise ValueError('Wrong DH subgroup')
    return power(peer, private, P).to_bytes(256,'big')

def probable_prime(n):
    # Miller-Rabin: write n-1 as odd * 2^s and test random bases.
    odd = n-1
    s = 0
    while odd % 2 == 0:
        odd //= 2
        s += 1
    for _ in range(64):
        x = power(2 + secrets.randbelow(n-3), odd, n)
        if x in (1,n-1):
            continue
        for _ in range(s-1):
            x = x*x % n
            if x == n-1:
                break
        else:
            return False
    return True

def prime(e):
    while True:
        # Set two high bits so the product has 2048 bits. Set low bit for odd.
        n = secrets.randbits(1024) | (3 << 1022) | 1
        if (n-1)%e == 0 or any(n%i == 0 for i in range(3,500,2)):
            continue
        if probable_prime(n):
            return n

def inverse(e, phi):
    # Extended Euclid tracks the coefficient of e at each division.
    a, b = phi, e
    x, y = 0, 1
    while b:
        quotient = a//b
        a, b = b, a-quotient*b
        x, y = y, x-quotient*y
    if a != 1:
        raise ValueError('No inverse')
    return x % phi

def rsa_keypair():
    e = 65537
    p = prime(e)
    q = prime(e)
    while p == q:
        q = prime(e)
    n = p*q
    phi = (p-1)*(q-1)
    d = inverse(e, phi)
    return dict(n=n,e=e,d=d)

def padded_hash(data):
    # PKCS #1 v1.5: 00 01 | FF padding | 00 | SHA-256 identifier | digest
    prefix = bytes.fromhex("3031300d060960864801650304020105000420")
    digest = prefix + sha256(data)
    return b'\0\1' + b'\xff'*(256-3-len(digest)) + b'\0' + digest

def rsa_sign(key,data):
    number = int.from_bytes(padded_hash(data),'big')
    signature = power(number,key['d'],key['n'])
    return signature.to_bytes(256,'big')

def rsa_verify(key,data,signature):
    number = int.from_bytes(signature,'big')
    if len(signature) != 256 or number >= key['n']:
        return False
    recovered = power(number,key['e'],key['n'])
    return secrets.compare_digest(recovered.to_bytes(256,'big'),padded_hash(data))

if __name__ == '__main__':
    for name,x,y,m in [('Alice public',5,6,23),('Bob public',5,15,23),
                       ('Alice secret',19,6,23),('Bob secret',8,15,23),
                       ('Sign hash',123,2753,3233),('Recover hash',2746,17,3233)]:
        print(name, f'{x}^{y} mod {m}')
        print('Result',power(x,y,m,True))
