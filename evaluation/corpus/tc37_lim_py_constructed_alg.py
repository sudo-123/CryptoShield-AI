import hashlib

def constructed_hash(data: bytes):
    # Static analysis limitation: runtime string concatenation
    alg = "sha" + "1"
    return hashlib.new(alg, data).hexdigest()
