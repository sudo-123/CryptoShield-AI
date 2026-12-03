import importlib

def load_crypto_provider(provider_name: str):
    return importlib.import_module(provider_name)
