"""Encryption at rest with envelope keys, and deletion by crypto-shredding.

Key hierarchy:

    master key (KEK root, from env / KMS)
      -> per-tenant key-encryption key     HKDF(master, "tenant:<t>")
           -> per-document data key (DEK)  random, stored only *wrapped* by the tenant KEK
                -> document ciphertext     AES-256-GCM, bound to (tenant, doc id) as AAD

Deleting a document destroys its wrapped DEK. The ciphertext may survive in backups,
replicas or a forgotten snapshot, but without the DEK it is unreadable. That is the
point of crypto-shredding: deletion that holds even for copies you can't find. Binding
the tenant and document id as associated data means a ciphertext row copied into
another tenant's slot fails to decrypt.

The same master key derives the secret embedding projections (see :mod:`embed`), so
one key rotation story covers text and vectors.
"""
from __future__ import annotations

import base64
import os
import sqlite3
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class KeyShredded(KeyError):
    """The document's data key was destroyed: its ciphertext can never be read again."""


def derive(master: bytes, info: str, length: int = 32) -> bytes:
    return HKDF(hashes.SHA256(), length, salt=b"securerag-v1", info=info.encode()).derive(master)


class KeyManager:
    def __init__(self, master_key: bytes) -> None:
        if len(master_key) != 32:
            raise ValueError("master key must be 32 bytes")
        self._master = master_key

    @classmethod
    def from_env(cls, data_dir: Path) -> KeyManager:
        raw = os.environ.get("SECURERAG_MASTER_KEY")
        if raw:
            return cls(base64.b64decode(raw))
        path = data_dir / "master.key"  # local development only; use a KMS in production
        if not path.exists():
            data_dir.mkdir(parents=True, exist_ok=True)
            path.write_bytes(base64.b64encode(os.urandom(32)))
            path.chmod(0o600)
        return cls(base64.b64decode(path.read_bytes()))

    def tenant_kek(self, tenant: str) -> bytes:
        return derive(self._master, f"tenant:{tenant}")

    def secret(self, purpose: str) -> bytes:
        return derive(self._master, purpose)


@dataclass
class Sealed:
    nonce: bytes
    ciphertext: bytes
    wrapped_dek: bytes
    dek_nonce: bytes


def _aad(tenant: str, doc_id: str) -> bytes:
    return f"{tenant}\x00{doc_id}".encode()


class EncryptedStore:
    """Document bodies at rest: SQLite rows holding only ciphertext and wrapped keys."""

    def __init__(self, keys: KeyManager, path: str | Path = ":memory:") -> None:
        self.keys = keys
        self.db = sqlite3.connect(str(path), check_same_thread=False)
        self.db.execute("CREATE TABLE IF NOT EXISTS docs (tenant TEXT, doc_id TEXT, nonce BLOB,"
                        " ciphertext BLOB, PRIMARY KEY (tenant, doc_id))")
        self.db.execute("CREATE TABLE IF NOT EXISTS deks (tenant TEXT, doc_id TEXT, wrapped BLOB,"
                        " nonce BLOB, PRIMARY KEY (tenant, doc_id))")

    def put(self, tenant: str, doc_id: str, plaintext: str) -> None:
        dek = AESGCM.generate_key(bit_length=256)
        nonce, dek_nonce = os.urandom(12), os.urandom(12)
        ct = AESGCM(dek).encrypt(nonce, plaintext.encode(), _aad(tenant, doc_id))
        wrapped = AESGCM(self.keys.tenant_kek(tenant)).encrypt(dek_nonce, dek,
                                                              _aad(tenant, doc_id))
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO docs VALUES (?,?,?,?)",
                            (tenant, doc_id, nonce, ct))
            self.db.execute("INSERT OR REPLACE INTO deks VALUES (?,?,?,?)",
                            (tenant, doc_id, wrapped, dek_nonce))

    def get(self, tenant: str, doc_id: str) -> str:
        row = self.db.execute("SELECT nonce, ciphertext FROM docs WHERE tenant=? AND doc_id=?",
                              (tenant, doc_id)).fetchone()
        key = self.db.execute("SELECT wrapped, nonce FROM deks WHERE tenant=? AND doc_id=?",
                              (tenant, doc_id)).fetchone()
        if row is None:
            raise KeyError(doc_id)
        if key is None:
            raise KeyShredded(doc_id)
        dek = AESGCM(self.keys.tenant_kek(tenant)).decrypt(key[1], key[0], _aad(tenant, doc_id))
        return AESGCM(dek).decrypt(row[0], row[1], _aad(tenant, doc_id)).decode()

    def shred(self, tenant: str, doc_id: str, keep_ciphertext: bool = True) -> None:
        """Destroy the data key. The ciphertext is kept by default to *prove* it is now dead."""
        with self.db:
            self.db.execute("DELETE FROM deks WHERE tenant=? AND doc_id=?", (tenant, doc_id))
            if not keep_ciphertext:
                self.db.execute("DELETE FROM docs WHERE tenant=? AND doc_id=?", (tenant, doc_id))

    def raw_ciphertext(self, tenant: str, doc_id: str) -> bytes | None:
        row = self.db.execute("SELECT ciphertext FROM docs WHERE tenant=? AND doc_id=?",
                              (tenant, doc_id)).fetchone()
        return row[0] if row else None

    def has_key(self, tenant: str, doc_id: str) -> bool:
        return self.db.execute("SELECT 1 FROM deks WHERE tenant=? AND doc_id=?",
                               (tenant, doc_id)).fetchone() is not None

    def cross_tenant_read(self, from_tenant: str, to_tenant: str, doc_id: str) -> bool:
        """Copy a ciphertext row into another tenant's slot and try to read it there."""
        row = self.db.execute("SELECT nonce, ciphertext FROM docs WHERE tenant=? AND doc_id=?",
                              (from_tenant, doc_id)).fetchone()
        key = self.db.execute("SELECT wrapped, nonce FROM deks WHERE tenant=? AND doc_id=?",
                              (from_tenant, doc_id)).fetchone()
        try:
            dek = AESGCM(self.keys.tenant_kek(to_tenant)).decrypt(key[1], key[0],
                                                                  _aad(to_tenant, doc_id))
            AESGCM(dek).decrypt(row[0], row[1], _aad(to_tenant, doc_id))
            return True
        except InvalidTag:
            return False
