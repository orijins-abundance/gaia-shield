# GAIA Shield — Master Credential Vault
# Encrypts all API keys, tokens, SSH keys with Fernet (AES-128-CBC + HMAC)
# Master key derived from environment or key file.

import os
import base64
import hashlib
import secrets
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

VAULT_DIR = Path.home() / ".gaia-shield"
VAULT_PATH = VAULT_DIR / "vault.enc"
KEY_PATH = VAULT_DIR / "master.key"
KEY_ENV = "GAIA_SHIELD_MASTER_KEY"


def _derive_key(password: str, salt: bytes | None = None) -> tuple[bytes, bytes]:
    """Derive a Fernet-compatible key from a password via PBKDF2."""
    if salt is None:
        salt = secrets.token_bytes(16)
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600_000)
    key = base64.urlsafe_b64encode(kdf.derive(password.encode()))
    return key, salt


def _get_master_key() -> bytes:
    """Load master key from env, file, or generate a new one."""
    # 1. Environment variable
    env_key = os.environ.get(KEY_ENV)
    if env_key:
        return base64.urlsafe_b64encode(hashlib.sha256(env_key.encode()).digest())

    # 2. Key file
    if KEY_PATH.exists():
        return KEY_PATH.read_bytes()

    # 3. Generate and save (first run)
    VAULT_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = Fernet.generate_key()
    KEY_PATH.write_bytes(key)
    KEY_PATH.chmod(0o600)
    return key


def _load_vault() -> bytes:
    """Read the encrypted vault blob."""
    if not VAULT_PATH.exists():
        return b""
    return VAULT_PATH.read_bytes()


def _save_vault(blob: bytes) -> None:
    """Write the encrypted vault blob."""
    VAULT_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    VAULT_PATH.write_bytes(blob)
    VAULT_PATH.chmod(0o600)


def get_fernet() -> Fernet:
    """Return an initialized Fernet instance."""
    return Fernet(_get_master_key())


def read_vault() -> dict[str, Any]:
    """Decrypt and return the full vault contents."""
    blob = _load_vault()
    if not blob:
        return {}
    f = get_fernet()
    try:
        plain = f.decrypt(blob)
        import json
        return json.loads(plain)
    except InvalidToken:
        raise RuntimeError("Vault decryption failed — wrong master key or corrupted vault")


def write_vault(data: dict[str, Any]) -> None:
    """Encrypt and persist vault data."""
    import json
    f = get_fernet()
    plain = json.dumps(data, indent=2).encode()
    _save_vault(f.encrypt(plain))


def get_credential(service: str, key: str) -> str | None:
    """Retrieve a single credential."""
    vault = read_vault()
    return vault.get(service, {}).get(key)


def set_credential(service: str, key: str, value: str) -> None:
    """Store a single credential."""
    vault = read_vault()
    vault.setdefault(service, {})[key] = value
    write_vault(vault)


def delete_credential(service: str, key: str) -> bool:
    """Delete a credential. Returns True if it existed."""
    vault = read_vault()
    if service in vault and key in vault[service]:
        del vault[service][key]
        if not vault[service]:
            del vault[service]
        write_vault(vault)
        return True
    return False


def list_services() -> list[str]:
    """List all services with stored credentials."""
    return list(read_vault().keys())


def list_keys(service: str) -> list[str]:
    """List credential keys for a service (values hidden)."""
    vault = read_vault()
    return list(vault.get(service, {}).keys())


def initialize_vault(seed_data: dict[str, dict[str, str]] | None = None) -> None:
    """First-time vault setup. Idempotent."""
    if VAULT_PATH.exists():
        return
    write_vault(seed_data or {})


def rotate_master_key() -> bytes:
    """Generate a new master key and re-encrypt the vault."""
    vault = read_vault()
    new_key = Fernet.generate_key()
    old_key = _get_master_key()
    # Save old key backup
    if KEY_PATH.exists():
        KEY_PATH.rename(KEY_PATH.with_suffix(".key.bak"))
    KEY_PATH.write_bytes(new_key)
    KEY_PATH.chmod(0o600)
    try:
        write_vault(vault)  # re-encrypt with new key
    except Exception:
        # Rollback
        KEY_PATH.write_bytes(old_key)
        KEY_PATH.chmod(0o600)
        raise
    return new_key
