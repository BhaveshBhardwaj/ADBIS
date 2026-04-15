from __future__ import annotations

import base64
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class EnvelopeKeyProvider:
    """MVP hook for external KMS integration."""

    def get_master_key(self) -> bytes:
        env_value = os.getenv("AES_MASTER_KEY_B64")
        if env_value:
            return base64.b64decode(env_value)
        return b"0" * 32


class PIIEncryptor:
    def __init__(self, provider: EnvelopeKeyProvider | None = None):
        self._provider = provider or EnvelopeKeyProvider()

    def encrypt(self, plaintext: str) -> dict[str, str]:
        key = self._provider.get_master_key()
        aes = AESGCM(key)
        nonce = os.urandom(12)
        ciphertext = aes.encrypt(nonce, plaintext.encode("utf-8"), None)
        return {
            "nonce_b64": base64.b64encode(nonce).decode("utf-8"),
            "ciphertext_b64": base64.b64encode(ciphertext).decode("utf-8"),
        }

    def decrypt(self, nonce_b64: str, ciphertext_b64: str) -> str:
        key = self._provider.get_master_key()
        aes = AESGCM(key)
        nonce = base64.b64decode(nonce_b64)
        ciphertext = base64.b64decode(ciphertext_b64)
        return aes.decrypt(nonce, ciphertext, None).decode("utf-8")
