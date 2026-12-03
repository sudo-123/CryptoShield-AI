from cryptography.hazmat.primitives.asymmetric import ec

def derive_shared(priv, peer_pub):
    return priv.exchange(ec.ECDH(), peer_pub)
