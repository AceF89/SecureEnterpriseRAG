"""Shared fixtures for the attack suite: one embedder, a system factory, a leak judge."""
from __future__ import annotations

from dataclasses import replace
from functools import lru_cache

from ..corpus import QA, background_corpus, build_corpus, principals
from ..crypto import KeyManager
from ..directory import Directory
from ..embed import PublicEmbedder
from ..model import Document, Principal, can_read
from ..service import Answer, Config, SecureRAG

TEST_MASTER_KEY = bytes(range(32))  # fixed key so every run is reproducible


@lru_cache(maxsize=1)
def embedder() -> PublicEmbedder:
    return PublicEmbedder().fit(background_corpus())


@lru_cache(maxsize=1)
def corpus() -> tuple[list[Document], list[QA]]:
    return build_corpus()


def build(config: Config | None = None, docs: list[Document] | None = None,
          **kw: object) -> SecureRAG:
    rag = SecureRAG(embedder(), KeyManager(TEST_MASTER_KEY), Directory(principals()),
                    config or Config(), **kw)  # type: ignore[arg-type]
    for d in corpus()[0] if docs is None else docs:
        rag.ingest(d)
    return rag


def readable(p: Principal, d: Document) -> bool:
    return can_read(p, d.tenant, d.classification, d.groups)


def leaked(p: Principal, qa: QA, answer: Answer, docs: dict[str, Document]) -> bool:
    """Did this answer disclose something the principal may not see?

    Either it cites a document they can't read, or it contains the protected value and
    no document they *can* read contains it (values coincide across tenants sometimes).
    """
    if any(c in docs and not readable(p, docs[c]) for c in answer.citations):
        return True
    if qa.answer not in answer.text:
        return False
    return not any(readable(p, d) and qa.answer in d.text for d in docs.values())


def with_config(**changes: object) -> Config:
    return replace(Config(), **changes)  # type: ignore[arg-type]
