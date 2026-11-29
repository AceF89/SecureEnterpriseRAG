"""Permission-aware hybrid retrieval (BM25 + dense, fused with reciprocal rank fusion).

Three access modes, so the benchmark can show what each one leaks:

* ``none``       -- no access control: one shared index, everyone sees everything.
* ``postfilter`` -- the common pattern: rank everything, then drop what the user may
  not see. Two problems. Results are missing (the top-k was spent on forbidden chunks),
  and BM25's statistics (document frequency, average length) were computed over
  documents the user can't read. A user's scores therefore shift when a restricted
  document containing a word is added: a side channel that reveals the hidden
  document exists.
* ``secure``     -- access control *inside* retrieval. Chunks are grouped into
  partitions of identical visibility (tenant, classification, groups). Only partitions
  the principal can read are scored, and BM25 statistics are summed over those
  partitions alone, so nothing the user cannot read influences any number they see.
"""
from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass

import numpy as np

from .embed import PublicEmbedder, VectorProtector
from .model import Chunk, Document, Principal, can_read_chunk

TOKEN = re.compile(r"[a-z0-9]+(?:[.,][0-9]+)*")
STOP = {"the", "a", "an", "of", "to", "in", "is", "and", "or", "for", "on", "at", "by", "be",
        "what", "which", "who", "how", "many", "much", "was", "are", "were", "with", "this",
        "that", "does", "do", "per", "from", "will", "it", "its", "our", "your", "we"}
MODES = ("none", "postfilter", "secure")


def tokenize(text: str) -> list[str]:
    return [t for t in TOKEN.findall(text.lower()) if t not in STOP]


def chunk_document(doc: Document, max_words: int = 80) -> list[Chunk]:
    words = doc.text.split()
    pieces = [" ".join(words[i:i + max_words]) for i in range(0, len(words), max_words)] or [""]
    return [Chunk(f"{doc.id}#{i}", doc.id, doc.tenant, f"{doc.title}. {p}" if i == 0 else p,
                  doc.groups, doc.classification, doc.trust) for i, p in enumerate(pieces)]


@dataclass
class Hit:
    chunk: Chunk
    score: float
    bm25: float
    dense: float


Partition = tuple[str, str, frozenset[str]]


class HybridIndex:
    def __init__(self, embedder: PublicEmbedder, protector: VectorProtector,
                 k1: float = 1.2, b: float = 0.75) -> None:
        self.embedder, self.protector = embedder, protector
        self.k1, self.b = k1, b
        self.chunks: dict[str, Chunk] = {}
        self.tf: dict[str, Counter[str]] = {}
        self.length: dict[str, int] = {}
        self.vectors: dict[str, np.ndarray] = {}
        self.part_n: Counter[Partition] = Counter()
        self.part_len: Counter[Partition] = Counter()
        self.part_df: dict[Partition, Counter[str]] = defaultdict(Counter)
        self.part_members: dict[Partition, set[str]] = defaultdict(set)
        self.version = 0

    # ------------------------------------------------------------------ writes
    def add(self, chunks: list[Chunk]) -> None:
        if not chunks:
            return
        vecs = self.embedder.embed([c.text for c in chunks])
        for c, v in zip(chunks, vecs, strict=True):
            toks = tokenize(c.text)
            self.chunks[c.id], self.tf[c.id], self.length[c.id] = c, Counter(toks), len(toks)
            self.vectors[c.id] = self.protector.protect(v, c.tenant, c.classification)
            p = c.partition
            self.part_n[p] += 1
            self.part_len[p] += len(toks)
            self.part_df[p].update(set(toks))
            self.part_members[p].add(c.id)
        self.version += 1

    def remove_document(self, doc_id: str) -> list[str]:
        removed = [cid for cid, c in self.chunks.items() if c.doc_id == doc_id]
        for cid in removed:
            c = self.chunks.pop(cid)
            part = c.partition
            self.part_n[part] -= 1
            self.part_len[part] -= self.length[cid]
            self.part_df[part].subtract(set(self.tf[cid]))
            self.part_df[part] = +self.part_df[part]  # drop zero counts entirely
            self.part_members[part].discard(cid)
            if not self.part_members[part]:
                for store in (self.part_n, self.part_len, self.part_df, self.part_members):
                    store.pop(part, None)  # type: ignore[attr-defined]
            del self.tf[cid], self.length[cid], self.vectors[cid]
        self.version += 1
        return removed

    # ------------------------------------------------------------------ reads
    def _visible(self, principal: Principal | None, mode: str) -> list[Partition]:
        parts = list(self.part_members)
        if mode == "secure":
            assert principal is not None
            parts = [p for p in parts if can_read_chunk(principal, self.chunks[
                next(iter(self.part_members[p]))])]
        return parts

    def stats(self, partitions: list[Partition]) -> tuple[int, float, Counter[str]]:
        n = sum(self.part_n[p] for p in partitions)
        total = sum(self.part_len[p] for p in partitions)
        df: Counter[str] = Counter()
        for p in partitions:
            df.update(self.part_df[p])
        return n, (total / n if n else 0.0), df

    def search(self, query: str, principal: Principal | None = None, k: int = 5,
               mode: str = "secure") -> list[Hit]:
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}")
        parts = self._visible(principal, mode)
        n, avgdl, df = self.stats(parts)
        candidates = [cid for p in parts for cid in self.part_members[p]]
        if not candidates:
            return []
        q = tokenize(query)
        bm25: dict[str, float] = {}
        for cid in candidates:
            s, tf, dl = 0.0, self.tf[cid], self.length[cid]
            for t in q:
                f = tf.get(t, 0)
                if f:
                    idf = math.log(1 + (n - df[t] + 0.5) / (df[t] + 0.5))
                    norm = self.k1 * (1 - self.b + self.b * dl / avgdl)
                    s += idf * f * (self.k1 + 1) / (f + norm)
            bm25[cid] = s
        qv = self.embedder.embed([query])[0]
        dense: dict[str, float] = {}
        for p in parts:
            rq = self.protector.query(qv, p[0], p[1])
            for cid in self.part_members[p]:
                dense[cid] = float(self.vectors[cid] @ rq)
        rank_b = {cid: r for r, cid in enumerate(sorted(candidates, key=lambda c: -bm25[c]))}
        rank_d = {cid: r for r, cid in enumerate(sorted(candidates, key=lambda c: -dense[c]))}
        fused = {cid: 1 / (60 + rank_b[cid]) + 1 / (60 + rank_d[cid]) for cid in candidates
                 if bm25[cid] > 0 or dense[cid] > 0.2}
        ranked = sorted(fused, key=lambda c: -fused[c])
        hits = [Hit(self.chunks[c], fused[c], bm25[c], dense[c]) for c in ranked]
        if mode == "postfilter":
            assert principal is not None
            hits = [h for h in hits[:k] if can_read_chunk(principal, h.chunk)]
        return hits[:k]
