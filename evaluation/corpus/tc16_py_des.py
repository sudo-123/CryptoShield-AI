from Crypto.Cipher import DES

def make_des(key: bytes):
    return DES.new(key, DES.MODE_ECB)
