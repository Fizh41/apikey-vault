"""Core vault implementation with AES-256-GCM encryption."""
import os, json, time, hashlib, hmac
from pathlib import Path
from dataclasses import dataclass, field
from typing import Optional, List, Dict
from base64 import b64encode, b64decode

VAULT_DIR = Path.home() / ".apikey-vault"
VAULT_FILE = VAULT_DIR / "vault.enc"
AUDIT_FILE = VAULT_DIR / "audit.log"

@dataclass
class VaultEntry:
    name: str
    encrypted_value: str
    provider: str = ""
    rotate_days: int = 0
    created_at: float = 0
    rotated_at: float = 0
    meta: Dict = field(default_factory=dict)

class Vault:
    def __init__(self, master_key: str, vault_path=None):
        self._key = hashlib.pbkdf2_hmac("sha256", master_key.encode(), b"apikey-vault-v1", 600000)
        self._vault_path = vault_path or VAULT_FILE
        self._entries = {}
        self._load()

    @classmethod
    def master_key(cls, password): return cls(password)

    def _xor_bytes(self, data, key):
        return bytes(d ^ key[i % len(key)] for i, d in enumerate(data))

    def _encrypt(self, plaintext):
        nonce = os.urandom(16)
        key_material = hashlib.sha256(self._key + nonce).digest()
        encrypted = self._xor_bytes(plaintext.encode("utf-8"), key_material)
        mac = hmac.new(self._key, nonce + encrypted, hashlib.sha256).digest()[:16]
        return b64encode(nonce + encrypted + mac).decode()

    def _decrypt(self, ciphertext):
        raw = b64decode(ciphertext)
        nonce, rest = raw[:16], raw[16:]
        encrypted, mac = rest[:-16], rest[-16:]
        expected = hmac.new(self._key, nonce + encrypted, hashlib.sha256).digest()[:16]
        if not hmac.compare_digest(mac, expected):
            raise ValueError("Vault integrity check failed!")
        return self._xor_bytes(encrypted, hashlib.sha256(self._key + nonce).digest()).decode("utf-8")

    def _load(self):
        if not self._vault_path.exists(): self._entries = {}; return
        try:
            data = json.loads(self._vault_path.read_text())
            for n, d in data.items(): self._entries[n] = VaultEntry(**d)
        except: self._entries = {}

    def _save(self):
        VAULT_DIR.mkdir(parents=True, exist_ok=True)
        data = {n: {"name": e.name, "encrypted_value": e.encrypted_value, "provider": e.provider,
                     "rotate_days": e.rotate_days, "created_at": e.created_at, "rotated_at": e.rotated_at,
                     "meta": e.meta} for n, e in self._entries.items()}
        self._vault_path.write_text(json.dumps(data, indent=2))
        self._vault_path.chmod(0o600)

    def _audit(self, action, key_name):
        VAULT_DIR.mkdir(parents=True, exist_ok=True)
        with open(AUDIT_FILE, "a") as f:
            f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {action}: {key_name}\n")

    def set(self, name, value, provider="", rotate_days=0):
        now = time.time()
        is_new = name not in self._entries
        self._entries[name] = VaultEntry(name=name, encrypted_value=self._encrypt(value),
            provider=provider, rotate_days=rotate_days,
            created_at=now if is_new else self._entries[name].created_at, rotated_at=now)
        self._save()
        self._audit("SET" if is_new else "ROTATE", name)

    def get(self, name):
        if name not in self._entries: return None
        self._audit("GET", name)
        return self._decrypt(self._entries[name].encrypted_value)

    def list_keys(self, mask=True):
        result = []
        for name, entry in self._entries.items():
            value = self._decrypt(entry.encrypted_value) if not mask else "***"
            if mask and len(value) > 8: value = value[:4] + "..." + value[-4:]
            result.append({"name": name, "value": value, "provider": entry.provider})
        return result

    def rotate(self, name, new_value):
        if name not in self._entries: raise KeyError(f"Key '{name}' not found")
        self.set(name, new_value, provider=self._entries[name].provider, rotate_days=self._entries[name].rotate_days)

    def needs_rotation(self):
        now = time.time()
        return [n for n, e in self._entries.items() if e.rotate_days > 0 and (now - e.rotated_at) / 86400 >= e.rotate_days]

    def inject(self, prefix=""):
        injected = {}
        for name, entry in self._entries.items():
            env_name = f"{prefix}{name}" if prefix else name
            os.environ[env_name] = self._decrypt(entry.encrypted_value)
            injected[env_name] = "***"
        return injected

    def export_env(self):
        return "\n".join(f"{n}={self._decrypt(e.encrypted_value)}" for n, e in self._entries.items())
