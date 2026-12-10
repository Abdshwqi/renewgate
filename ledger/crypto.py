"""Authenticated AES-256-GCM envelope encryption at rest for tenant secrets.

* Every secret is encrypted with a fresh 96-bit random nonce and bound to the
  owning ``tenant_id`` via AEAD Associated Authenticated Data (AAD), so copying
  an encrypted Stripe key row from Tenant A to Tenant B fails decryption.
* Supports zero-downtime key rotation via comma-separated key rings in
  ``RENEWGATE_SECRETS_ENCRYPTION_KEY="new_primary_secret,previous_secret"``:
  all new writes and ``rotate_tenant_secrets()`` encrypt with the first key,
  while reads try each key in order.
"""

from __future__ import annotations

import base64
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from engine.models import validate_tenant_id

ENVELOPE_PREFIX = "enc:v1:"
MIN_KEY_PASSPHRASE_LEN = 16
_NONCE_BYTES = 12
_GCM_TAG_BYTES = 16
_HKDF_SALT = b"renewgate:tenant-secrets:hkdf-salt:v1"
_HKDF_INFO = b"renewgate:tenant-secrets:aes-256-gcm:v1"


class SecretEncryptionError(RuntimeError):
    """Raised (fail-closed) when tenant secrets cannot be decrypted or key config is invalid."""


def is_encrypted_envelope(value: str | None) -> bool:
    return isinstance(value, str) and value.startswith(ENVELOPE_PREFIX)


def _derive_aes256_key(secret_material: str) -> bytes:
    if len(secret_material) < MIN_KEY_PASSPHRASE_LEN:
        raise SecretEncryptionError(
            f"Each encryption key in RENEWGATE_SECRETS_ENCRYPTION_KEY must be at least "
            f"{MIN_KEY_PASSPHRASE_LEN} characters"
        )
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_HKDF_SALT,
        info=_HKDF_INFO,
    )
    return hkdf.derive(secret_material.encode("utf-8"))


def _tenant_aad(tenant_id: str) -> bytes:
    tid = validate_tenant_id(tenant_id)
    return f"renewgate:tenant:{tid}".encode("utf-8")


class SecretBox:
    """AES-256-GCM key-ring cipher for tenant integration credentials."""

    def __init__(self, keys: list[bytes] | None = None):
        self._aeads: list[AESGCM] = [AESGCM(k) for k in (keys or [])]

    @classmethod
    def from_key_string(cls, raw_keys: str | None) -> "SecretBox":
        if raw_keys is None or not raw_keys.strip():
            return cls([])
        parts = [part.strip() for part in raw_keys.split(",") if part.strip()]
        if not parts:
            raise SecretEncryptionError("RENEWGATE_SECRETS_ENCRYPTION_KEY contains no valid keys")
        derived = [_derive_aes256_key(part) for part in parts]
        return cls(derived)

    @property
    def enabled(self) -> bool:
        return bool(self._aeads)

    def encrypt(self, value: str | None, *, tenant_id: str) -> str | None:
        if value is None or value == "":
            return None
        aad = _tenant_aad(tenant_id)
        plaintext = self.decrypt(value, tenant_id=tenant_id) if is_encrypted_envelope(value) else value
        assert plaintext is not None
        if not self.enabled:
            return plaintext
        nonce = os.urandom(_NONCE_BYTES)
        ciphertext = self._aeads[0].encrypt(nonce, plaintext.encode("utf-8"), aad)
        encoded = base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")
        return f"{ENVELOPE_PREFIX}{encoded}"

    def decrypt(self, stored: str | None, *, tenant_id: str) -> str | None:
        if stored is None or stored == "":
            return None
        tid = validate_tenant_id(tenant_id)
        if not is_encrypted_envelope(stored):
            return stored
        if not self.enabled:
            raise SecretEncryptionError(
                f"Tenant '{tid}' has encrypted secrets in the database, but "
                "RENEWGATE_SECRETS_ENCRYPTION_KEY is not configured; refusing to proceed"
            )
        token = stored[len(ENVELOPE_PREFIX) :]
        try:
            raw = base64.urlsafe_b64decode(token.encode("ascii"))
        except Exception as exc:
            raise SecretEncryptionError(f"Malformed encrypted secret envelope for tenant '{tid}'") from exc
        if len(raw) <= _NONCE_BYTES + _GCM_TAG_BYTES:
            raise SecretEncryptionError(f"Truncated encrypted secret envelope for tenant '{tid}'")

        nonce = raw[:_NONCE_BYTES]
        ciphertext = raw[_NONCE_BYTES:]
        aad = _tenant_aad(tid)
        for aead in self._aeads:
            try:
                decrypted = aead.decrypt(nonce, ciphertext, aad)
                return decrypted.decode("utf-8")
            except (InvalidTag, UnicodeDecodeError):
                continue
        raise SecretEncryptionError(
            f"Failed to decrypt secret for tenant '{tid}': wrong key, tampered ciphertext, "
            "or cross-tenant secret transplant"
        )

    def needs_reencryption(self, stored: str | None, *, tenant_id: str) -> bool:
        """True if ``stored`` is plaintext or encrypted under a non-primary rotated key."""
        if not self.enabled or stored is None or stored == "":
            return False
        if not is_encrypted_envelope(stored):
            return True
        token = stored[len(ENVELOPE_PREFIX) :]
        try:
            raw = base64.urlsafe_b64decode(token.encode("ascii"))
            nonce, ciphertext = raw[:_NONCE_BYTES], raw[_NONCE_BYTES:]
            self._aeads[0].decrypt(nonce, ciphertext, _tenant_aad(tenant_id))
            return False
        except Exception:
            # Verify it decrypts under one of the fallback keys (raises if corrupt/wrong key)
            self.decrypt(stored, tenant_id=tenant_id)
            return True
