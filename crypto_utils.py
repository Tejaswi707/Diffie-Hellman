# crypto_utils.py
# Contains all cryptographic utilities for Diffie-Hellman and AES operations.

import secrets
import hashlib
from Crypto.Cipher import AES
import base64

# ----- Diffie-Hellman parameters (safe prime) -----
# Demo prime (shortened RFC 3526 2048-bit prime for example)
p = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A63A36210000000000090563", 16
)
g = 2

# ----- Diffie-Hellman Key Generation -----
def generate_private_key(bits=256):
    return secrets.randbits(bits) | 1

def generate_public_key(private_key):
    return pow(g, private_key, p)

def compute_shared_key(received_pub, private_key):
    shared_secret = pow(received_pub, private_key, p)
    shared_bytes = shared_secret.to_bytes((shared_secret.bit_length() + 7) // 8, 'big')
    # Derive 32-byte AES key
    return hashlib.sha256(shared_bytes).digest()

# ----- AES Encryption (CBC mode) -----
BLOCK_SIZE = AES.block_size  # 16 bytes

def pad(data):
    pad_len = BLOCK_SIZE - len(data) % BLOCK_SIZE
    return data + bytes([pad_len]) * pad_len

def unpad(data):
    return data[:-data[-1]]

def encrypt_message(plaintext, key):
    iv = secrets.token_bytes(BLOCK_SIZE)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    ct = cipher.encrypt(pad(plaintext.encode()))
    return base64.b64encode(iv + ct).decode()

def decrypt_message(b64_ciphertext, key):
    data = base64.b64decode(b64_ciphertext)
    iv = data[:BLOCK_SIZE]
    ct = data[BLOCK_SIZE:]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    pt = unpad(cipher.decrypt(ct))
    return pt.decode()
