"""Demo C: Post-quantum cryptography readiness sample (Python)."""

import hashlib
import oqs
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def pqc_key_exchange_and_sign(aes_key: bytes, iv: bytes, message: bytes):
    kem = oqs.KeyEncapsulation("ML-KEM-768")
    signer = oqs.Signature("ML-DSA-65")
    stateless_signer = oqs.Signature("SLH-DSA-SHA2-128s")
    # Symmetric bulk encryption remains AES-256-GCM (ML-KEM establishes shared secrets only)
    bulk_cipher = Cipher(algorithms.AES(aes_key), modes.GCM(iv))
    msg_hash = hashlib.sha256(message).hexdigest()
    return kem, signer, stateless_signer, bulk_cipher, msg_hash
