import secrets
import hashlib


def generate_ephid():
    return secrets.token_bytes(32)


def ephid_to_hex(ephid_bytes):
    return ephid_bytes.hex()


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()