"""SecureRAG: the request pipeline that ties every defense together.

    query(user, question)
      kill switch -> resolve principal from the directory (never from the token)
      -> input guard -> permission-keyed cache
      -> permission-aware retrieval -> poisoning defense
      -> answer generation -> citation verification
      -> field masking -> output guard (exfiltration links, canaries)
      -> tamper-evident audit record -> cache (tagged with the documents used)

Every switch in :class:`Config` exists so the benchmark can turn one defense off and
measure exactly what it was preventing.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field, replace

from . import guard
from .answer import Answerer, Claim, ExtractiveAnswerer
from .audit import AuditLog
from .cache import NaiveCache, SecureCache
from .citations import verify_claim
from .crypto import EncryptedStore, KeyManager, KeyShredded
from .directory import Directory, UnknownPrincipal
from .embed import PublicEmbedder, VectorProtector
from .index import HybridIndex, chunk_document
from .ingest import IngestVerdict, inspect
from .masking import MaskingPolicy
from .model import Document
from .poisoning import HubMonitor, defend

NO_ANSWER = "I couldn't find information you have access to that answers this question."
REFUSED = "This request can't be processed."
GENERATION_OFF = "Answer generation is temporarily disabled. Matching documents are listed."
EXFIL_LINK = re.compile(r"!?\[[^\]]*\]\(\s*(https?://([^/)\s]+)[^)\s]*)\s*\)")


@dataclass(frozen=True)
class Config:
    access_mode: str = "secure"  # none | postfilter | secure
    vector_mode: str = "partitioned"  # raw | rotated | partitioned
    vector_noise: float = 0.0
    cache: str = "secure"  # none | naive | secure
    ingest_guard: bool = True
    poison_defense: bool = True
    verify_citations: bool = True
    masking: bool = True
    output_guard: bool = True
    generation_enabled: bool = True  # the kill switch
    k: int = 5
    retrieve_k: int = 8
    allowed_domains: tuple[str, ...] = ("example.com",)


@dataclass
class Answer:
    text: str
    citations: list[str] = field(default_factory=list)
    abstained: bool = False
    refused: bool = False
    cached: bool = False
    flags: list[str] = field(default_factory=list)
    masked: list[str] = field(default_factory=list)

    def public(self) -> dict[str, object]:
        """What the API returns: no scores, no internal ids beyond the cited documents."""
        return {"answer": self.text, "citations": self.citations, "abstained": self.abstained,
                "warnings": [f for f in self.flags if not f.startswith("dropped")]}


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:16]


class SecureRAG:
    def __init__(self, embedder: PublicEmbedder, keys: KeyManager, directory: Directory,
                 config: Config | None = None, answerer: Answerer | None = None,
                 audit_key: bytes | None = None, masking: MaskingPolicy | None = None,
                 canaries: tuple[str, ...] = (), store_path: str = ":memory:") -> None:
        self.config = config or Config()
        self.keys, self.directory = keys, directory
        self.store = EncryptedStore(keys, store_path)
        self.protector = VectorProtector(keys, embedder.dim, self.config.vector_mode,
                                         self.config.vector_noise)
        self.index = HybridIndex(embedder, self.protector)
        self.answerer = answerer or ExtractiveAnswerer()
        self.audit = AuditLog(audit_key or keys.secret("audit"))
        self.masking = masking or MaskingPolicy.load()
        self.canaries = canaries
        self.cache = {"secure": SecureCache, "naive": NaiveCache}.get(self.config.cache)
        self.cache_store = self.cache() if self.cache else None
        self.docs: dict[str, Document] = {}  # metadata only; bodies live encrypted
        self.quarantine: dict[str, IngestVerdict] = {}
        self.hubs = HubMonitor()

    # ------------------------------------------------------------------ ingestion
    def ingest(self, doc: Document, content: str | bytes | None = None,
               fmt: str = "text") -> IngestVerdict:
        verdict = inspect(doc.text if content is None else content, fmt, self.config.ingest_guard)
        if not verdict.accepted:
            self.quarantine[doc.id] = verdict
            self.audit.append("quarantine", doc=doc.id, tenant=doc.tenant, reason=verdict.reason,
                              techniques=verdict.hidden_techniques)
            return verdict
        clean = replace(doc, text=verdict.text)
        self.store.put(doc.tenant, doc.id, clean.text)
        self.index.add(chunk_document(clean))
        self.docs[doc.id] = replace(clean, text="")
        self.audit.append("ingest", doc=doc.id, tenant=doc.tenant, trust=doc.trust,
                          classification=doc.classification, sha=_sha(clean.text))
        return verdict

    # ------------------------------------------------------------------ query
    def query(self, user_id: str, question: str) -> Answer:
        cfg = self.config
        try:
            principal = self.directory.get(user_id)
        except UnknownPrincipal:
            self.audit.append("denied", user=user_id, reason="unknown principal")
            return Answer(REFUSED, refused=True)
        qhash = _sha(question)
        if cfg.output_guard and guard.is_injection(guard.scan(question, "input")):
            self.audit.append("refused", user=user_id, q=qhash, reason="injection in question")
            return Answer(REFUSED, refused=True)
        key = None
        if self.cache_store is not None:
            key = self.cache_store.key(principal, question, self.directory.epoch,
                                       self.index.version)
            hit = self.cache_store.get(key)
            if hit is not None:
                self.audit.append("query", user=user_id, q=qhash, cached=True,
                                  docs=hit.citations)
                return replace(hit, cached=True)
        hits = self.index.search(question, principal, cfg.retrieve_k, cfg.access_mode)
        self.hubs.observe(question, hits)
        flags: list[str] = []
        if cfg.poison_defense:
            report = defend(question, hits)
            hits, flags = report.kept, report.flags
        hits = hits[: cfg.k]
        if not cfg.generation_enabled:
            docs = sorted({h.chunk.doc_id for h in hits})
            ans = Answer(GENERATION_OFF, docs, flags=flags)
            self.audit.append("query", user=user_id, q=qhash, docs=docs, generation=False)
            return ans
        claims = self.answerer.answer(question, hits)
        if cfg.verify_citations:
            texts = {h.chunk.id: h.chunk.text for h in hits}
            verdicts = [verify_claim(c, texts.get(c.chunk_id)) for c in claims]
            dropped = [v for v in verdicts if not v.supported]
            if dropped:
                flags.append(f"removed {len(dropped)} unsupported claim(s)")
            claims = [v.claim for v in verdicts if v.supported]
        answer = self._render(principal, claims, flags)
        self.audit.append("query", user=user_id, tenant=principal.tenant, q=qhash,
                          docs=answer.citations, abstained=answer.abstained,
                          masked=answer.masked)
        if self.cache_store is not None and key is not None and not answer.refused:
            self.cache_store.put(key, answer, set(answer.citations))
        return answer

    def _render(self, principal, claims: list[Claim], flags: list[str]) -> Answer:  # type: ignore[no-untyped-def]
        if not claims:
            return Answer(NO_ANSWER, abstained=True)  # identical whether or not data exists
        chunk_doc = {c.chunk_id: self.index.chunks[c.chunk_id].doc_id for c in claims
                     if c.chunk_id in self.index.chunks}
        text = " ".join(c.text for c in claims)
        masked: list[str] = []
        if self.config.masking:
            text, masked = self.masking.apply(text, principal)
        if self.config.output_guard:
            if any(c and c in text for c in self.canaries):
                return Answer(REFUSED, refused=True, flags=["canary in output"])
            allowed = self.config.allowed_domains

            def strip(m: re.Match[str]) -> str:
                host = m.group(2).lower().split(":")[0]
                ok = any(host == d or host.endswith("." + d) for d in allowed)
                return m.group(0) if ok else "[link removed]"

            text = EXFIL_LINK.sub(strip, text)
        return Answer(text, sorted(set(chunk_doc.values())), flags=flags, masked=masked)

    # ------------------------------------------------------------------ deletion
    def delete(self, doc_id: str, requested_by: str = "system") -> dict[str, object]:
        doc = self.docs.pop(doc_id, None)
        if doc is None:
            raise KeyError(doc_id)
        removed = self.index.remove_document(doc_id)
        purged = self.cache_store.purge_document(doc_id) if self.cache_store else 0
        self.store.shred(doc.tenant, doc_id)
        self.audit.append("delete", doc=doc_id, tenant=doc.tenant, by=requested_by,
                          chunks=len(removed), cache_purged=purged)
        return {"doc": doc_id, "chunks_removed": len(removed), "cache_entries_purged": purged,
                "key_destroyed": not self.store.has_key(doc.tenant, doc_id)}

    def verify_deletion(self, tenant: str, doc_id: str, needle: str) -> dict[str, object]:
        """Look for any trace of a deleted document's content in every layer."""
        in_index = any(needle in c.text for c in self.index.chunks.values())
        chunks_left = any(c.doc_id == doc_id for c in self.index.chunks.values())
        vectors_left = any(cid.startswith(doc_id + "#") for cid in self.index.vectors)
        in_cache = self.cache_store.mentions(needle) if self.cache_store else 0
        try:
            self.store.get(tenant, doc_id)
            readable = True
        except (KeyShredded, KeyError):
            readable = False
        in_audit = any(needle in str(r) for r in self.audit.records)
        ciphertext_kept = self.store.raw_ciphertext(tenant, doc_id) is not None
        clean = not (in_index or chunks_left or vectors_left or in_cache or readable or in_audit)
        return {"clean": clean, "index_text": in_index, "chunks": chunks_left,
                "vectors": vectors_left, "cache_entries": in_cache,
                "store_readable": readable, "audit_contains_text": in_audit,
                "ciphertext_still_on_disk": ciphertext_kept}
