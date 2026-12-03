"""Demo A: Conventional cryptographic application (Python)."""

import hashlib
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def generate_service_keys():
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ec_key = ec.generate_private_key(ec.SECP256R1())
    ed_key = ed25519.Ed25519PrivateKey.generate()
    return rsa_key, ec_key, ed_key


def establish_and_sign(ec_key, payload: bytes):
    shared = ec_key.exchange(ec.ECDH(), ec_key.public_key())
    sig = ec_key.sign(payload, ec.ECDSA(hashes.SHA256()))
    return shared, sig


def encrypt_payload(aes_key: bytes, iv: bytes, plaintext: bytes):
    cipher = Cipher(algorithms.AES(aes_key), modes.GCM(iv))
    digest = hashlib.sha256(plaintext).hexdigest()
    return cipher, digest
