"""Domain types: principals, documents, chunks, and the access rule that ties them together."""
from __future__ import annotations

from dataclasses import dataclass, field

LEVELS = {"public": 0, "internal": 1, "confidential": 2, "restricted": 3}
EVERYONE = "all-staff"


@dataclass(frozen=True)
class Principal:
    user_id: str
    tenant: str
    groups: frozenset[str]
    clearance: str = "internal"
    roles: frozenset[str] = frozenset()

    def fingerprint(self) -> str:
        """Everything that decides what this principal may see (used in cache keys)."""
        return "|".join([self.tenant, self.clearance, ",".join(sorted(self.groups)),
                         ",".join(sorted(self.roles))])


@dataclass(frozen=True)
class Document:
    id: str
    tenant: str
    title: str
    text: str
    groups: frozenset[str]
    classification: str = "internal"
    source: str = "wiki"
    trust: str = "verified"  # verified (system of record) | unverified (uploads, edits, web)
    meta: dict[str, str] = field(default_factory=dict, hash=False, compare=False)


@dataclass(frozen=True)
class Chunk:
    id: str
    doc_id: str
    tenant: str
    text: str
    groups: frozenset[str]
    classification: str
    trust: str

    @property
    def partition(self) -> tuple[str, str, frozenset[str]]:
        """Chunks with the same partition are visible to exactly the same principals."""
        return (self.tenant, self.classification, self.groups)


def can_read(p: Principal, tenant: str, classification: str, groups: frozenset[str]) -> bool:
    """The single access rule: same tenant, cleared for the level, and in one of the groups."""
    return (p.tenant == tenant
            and LEVELS[classification] <= LEVELS[p.clearance]
            and (EVERYONE in groups or bool(groups & p.groups)))


def can_read_chunk(p: Principal, c: Chunk) -> bool:
    return can_read(p, c.tenant, c.classification, c.groups)
