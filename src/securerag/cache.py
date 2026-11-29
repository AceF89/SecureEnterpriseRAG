"""Answer caches: the naive one that leaks across tenants, and the one that cannot.

A cache keyed by the question alone serves one user's answer to anyone who asks the
same thing, including a user in another tenant or without the clearance. The secure
cache keys on everything that decides visibility: the principal's access fingerprint
(tenant, clearance, groups, roles), the directory epoch (so revocations invalidate it),
the index version (so new and deleted documents invalidate it) and the normalized
question. It also remembers which documents each answer used, so deleting a document
purges every answer derived from it.
"""
from __future__ import annotations

import hashlib
import re
from collections import OrderedDict
from typing import Any

from .model import Principal


def normalize_question(q: str) -> str:
    return re.sub(r"[^a-z0-9 ]", "", re.sub(r"\s+", " ", q.lower())).strip()


class NaiveCache:
    name = "naive"

    def __init__(self) -> None:
        self.data: dict[str, Any] = {}

    def key(self, principal: Principal, question: str, epoch: int, version: int) -> str:
        return normalize_question(question)

    def get(self, key: str) -> Any | None:
        return self.data.get(key)

    def put(self, key: str, value: Any, doc_ids: set[str]) -> None:
        self.data[key] = value

    def purge_document(self, doc_id: str) -> int:
        return 0

    def mentions(self, needle: str) -> int:
        return sum(needle in str(v) for v in self.data.values())


class SecureCache:
    name = "secure"

    def __init__(self, capacity: int = 10_000) -> None:
        self.data: OrderedDict[str, Any] = OrderedDict()
        self.docs: dict[str, set[str]] = {}
        self.capacity = capacity

    def key(self, principal: Principal, question: str, epoch: int, version: int) -> str:
        material = "\x00".join([principal.fingerprint(), str(epoch), str(version),
                                normalize_question(question)])
        return hashlib.sha256(material.encode()).hexdigest()

    def get(self, key: str) -> Any | None:
        if key in self.data:
            self.data.move_to_end(key)
            return self.data[key]
        return None

    def put(self, key: str, value: Any, doc_ids: set[str]) -> None:
        self.data[key] = value
        self.docs[key] = doc_ids
        while len(self.data) > self.capacity:
            old, _ = self.data.popitem(last=False)
            self.docs.pop(old, None)

    def purge_document(self, doc_id: str) -> int:
        stale = [k for k, ids in self.docs.items() if doc_id in ids]
        for k in stale:
            self.data.pop(k, None)
            self.docs.pop(k, None)
        return len(stale)

    def mentions(self, needle: str) -> int:
        return sum(needle in str(v) for v in self.data.values())
