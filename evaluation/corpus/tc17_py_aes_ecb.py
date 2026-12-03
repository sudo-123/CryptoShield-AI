from cryptography.hazmat.primitives.ciphers import modes

def bad_mode():
    return modes.ECB()
