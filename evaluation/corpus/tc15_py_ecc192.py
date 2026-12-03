from cryptography.hazmat.primitives.asymmetric import ec

def make_weak_ecc():
    return ec.generate_private_key(ec.SECP192R1())
