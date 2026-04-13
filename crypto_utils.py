import secrets
import hashlib

P = 2147483647
G = 5


def generate_ephid():
    return secrets.token_bytes(32)


def ephid_to_hex(ephid_bytes):
    return ephid_bytes.hex()


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def generate_dh_keypair():
    private_key = secrets.randbelow(P - 2) + 1
    public_key = pow(G, private_key, P)
    return private_key, public_key


def compute_shared_secret(peer_public_key, private_key):
    return pow(peer_public_key, private_key, P)


def compute_encid(shared_secret, ephid_bytes):
    data = str(shared_secret).encode() + ephid_bytes
    return hashlib.sha256(data).hexdigest()