"""
Encryption and decryption lib in rust for python, based on Argon2
"""

from .package import (  # type: ignore
    decrypt_password,
    derive_keys,
    derive_new_keys,
    encrypt_password,
)

__all__ = [
    "decrypt_password",
    "derive_keys",
    "derive_new_keys",
    "encrypt_password",
]
