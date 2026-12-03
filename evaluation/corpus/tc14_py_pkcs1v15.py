from cryptography.hazmat.primitives.asymmetric import padding

def get_padding():
    return padding.PKCS1v15()
