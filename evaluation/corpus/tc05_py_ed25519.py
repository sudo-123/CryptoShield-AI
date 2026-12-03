from cryptography.hazmat.primitives.asymmetric import ed25519

def make_ed():
    return ed25519.Ed25519PrivateKey.generate()
