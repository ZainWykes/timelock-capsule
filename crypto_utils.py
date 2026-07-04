"""
crypto_utils.py — AES-256-GCM hybrid encryption layer.

The time-lock puzzle (puzzle.py) protects a random AES-256 key.
That AES key is what actually encrypts your real secret (file, text,
whatever). This hybrid design mirrors how RSA/ECC are used in the real
world: asymmetric/puzzle crypto protects a symmetric key, and the fast
symmetric cipher handles the bulk data.
"""

import os
from Crypto.Cipher import AES

AES_KEY_BYTES = 32  # AES-256


def generate_aes_key() -> bytes:
    return os.urandom(AES_KEY_BYTES)


def aes_encrypt(plaintext: bytes, key: bytes):
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return {"nonce": cipher.nonce, "ciphertext": ciphertext, "tag": tag}


def aes_decrypt(ciphertext: bytes, key: bytes, nonce: bytes, tag: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)
