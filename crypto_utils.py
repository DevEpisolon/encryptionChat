"""Encryption helpers: password -> key (PBKDF2), key + text -> ciphertext (AES-GCM)."""

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# A fixed salt means the same password always gives the same key, so clients
# need no extra setup step. The downside is explained in the README.
APP_SALT = b"encrypted-chat-v1"
ITERATIONS = 600_000  # deliberately slow, to make guessing passwords expensive
KEY_SIZE = 32  # bytes = 256 bits, which makes this AES-256
NONCE_SIZE = 12  # bytes, the standard size for GCM


class DecryptionError(Exception):
    """Wrong password, or the message was changed on the way."""


def derive_key(password: str) -> bytes:
    kdf = PBKDF2HMAC(algorithm=SHA256(), length=KEY_SIZE, salt=APP_SALT,
                     iterations=ITERATIONS)
    return kdf.derive(password.encode())


def encrypt(key: bytes, text: str) -> bytes:
    """Return nonce + ciphertext. GCM puts its 16-byte tag at the end."""
    nonce = os.urandom(NONCE_SIZE)  # must never repeat with the same key
    return nonce + AESGCM(key).encrypt(nonce, text.encode(), None)


def decrypt(key: bytes, data: bytes) -> str:
    """Reverse encrypt(). Raises DecryptionError if the tag does not match."""
    nonce, ciphertext = data[:NONCE_SIZE], data[NONCE_SIZE:]
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, None).decode()
    except (InvalidTag, ValueError):  # ValueError: data too short to be valid
        raise DecryptionError("wrong password or tampered message") from None
