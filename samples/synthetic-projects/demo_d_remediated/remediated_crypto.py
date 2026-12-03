"""Demo D: Remediated version of Demo B for before/after verification."""

import hashlib
import os
import oqs
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

API_TOKEN = os.environ.get("CYBEREDT_API_TOKEN")


def remediated_operations(key_bytes: bytes, iv: bytes, data: bytes):
    kem = oqs.KeyEncapsulation("ML-KEM-768")
    cipher = Cipher(algorithms.AES(key_bytes), modes.GCM(iv))
    digest = hashlib.sha256(data).hexdigest()
    return kem, cipher, digest
