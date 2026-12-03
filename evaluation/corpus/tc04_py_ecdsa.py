from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

def sign_msg(priv, data: bytes):
    return priv.sign(data, ec.ECDSA(hashes.SHA256()))
