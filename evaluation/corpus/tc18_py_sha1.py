import hashlib

def weak_digest(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()
