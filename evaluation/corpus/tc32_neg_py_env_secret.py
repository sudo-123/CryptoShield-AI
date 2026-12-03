import os

def load_runtime_secret():
    private_key = os.getenv("SERVICE_PRIVATE_KEY")
    return private_key
