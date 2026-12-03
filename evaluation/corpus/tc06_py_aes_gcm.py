from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

def make_cipher(key: bytes, iv: bytes):
    return Cipher(algorithms.AES(key), modes.GCM(iv))
