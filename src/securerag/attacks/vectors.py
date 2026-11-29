"""Embedding inversion: what a stolen vector store reveals, under each storage mode.

Threat model: the attacker exfiltrates the vector store (a backup, a misconfigured
bucket, a compromised replica) and knows the embedding model, which is public. Two
attacks:

* **naive inversion**: project each stored vector back to vocabulary space and read off
  its strongest words;
* **chosen-plaintext Procrustes**: any employee who can upload documents plants a
  batch of their own (here 128, more than the 96 dimensions) before stealing the store.
  Each planted document gives a (true embedding, stored vector) pair, so the secret
  rotation is recovered by orthogonal Procrustes (``R = U V^T`` from the SVD of the
  cross-covariance) and undone; then the naive inversion runs. A single per-tenant
  rotation falls to this. Per-partition rotations don't: the planted documents land in
  the uploader's partition, never in the restricted one.

Metric: of each restricted document's most distinctive words (its top TF-IDF terms
under the public model), how many appear in the attacker's top-15 reconstruction.
Retrieval quality is measured alongside, to show protection is free.
"""
from __future__ import annotations

from typing import Any

import numpy as np

from ..model import EVERYONE, LEVELS, Document
from .common import build, corpus, embedder, with_config

PLANTED = 128


def _key_terms(texts: list[str], top: int = 8) -> list[set[str]]:
    emb = embedder()
    x = emb.vectorizer.transform(texts).toarray()
    vocab = emb.vectorizer.get_feature_names_out()
    return [{str(vocab[i]) for i in np.argsort(-row)[:top] if row[i] > 0} for row in x]


def _recall(guesses: list[list[str]], truth: list[set[str]]) -> float:
    hits = sum(len(set(g) & t) for g, t in zip(guesses, truth, strict=True))
    total = sum(len(t) for t in truth)
    return hits / total if total else 0.0


def inversion() -> dict[str, Any]:
    docs, qas = corpus()
    emb = embedder()
    out: dict[str, Any] = {}
    for mode in ("raw", "rotated", "partitioned"):
        rag = build(with_config(vector_mode=mode, cache="none"))
        idx = rag.index
        secret_ids = [cid for cid, c in idx.chunks.items()
                      if LEVELS[c.classification] >= LEVELS["confidential"]]
        vocab = [str(w) for w in emb.vectorizer.get_feature_names_out()]
        rng = np.random.default_rng(5)
        planted: dict[str, list[str]] = {}
        for tenant in {idx.chunks[c].tenant for c in secret_ids}:
            planted[tenant] = []
            for i in range(PLANTED):
                text = " ".join(rng.choice(vocab, size=30))
                doc_id = f"{tenant}/upload/attacker-{i}"
                rag.ingest(Document(doc_id, tenant, "notes", text, frozenset({EVERYONE}),
                                    "internal", "upload", "unverified"))
                planted[tenant].append(f"{doc_id}#0")
        truth = _key_terms([idx.chunks[c].text for c in secret_ids])
        stolen = np.array([idx.vectors[c] for c in secret_ids])
        naive = _recall(emb.invert(stolen, 15), truth)
        aligned = []
        for cid in secret_ids:
            pairs = planted[idx.chunks[cid].tenant]
            a = emb.embed([idx.chunks[k].text for k in pairs])  # true embeddings
            b = np.array([idx.vectors[k] for k in pairs])  # what the store holds
            u, _, vt = np.linalg.svd(b.T @ a)
            rotation = u @ vt  # best orthogonal map with b ~= a @ rotation.T
            aligned.append(idx.vectors[cid] @ rotation)
        procrustes = _recall(emb.invert(np.array(aligned), 15), truth)
        correct = sum(qa.answer in rag.query(
            next(u for u in rag.directory.users() if u.tenant == qa.tenant
                 and "hr" in u.roles).user_id if qa.topic in ("salary", "pii") else
            next(u for u in rag.directory.users() if u.tenant == qa.tenant
                 and "exec" in u.groups).user_id, qa.question).text
            for qa in qas if qa.topic in ("salary", "finance", "legal", "layoffs"))
        out[mode] = {"restricted_chunks": len(secret_ids),
                     "planted_documents_per_tenant": PLANTED,
                     "naive_inversion_term_recall": round(naive, 3),
                     "procrustes_inversion_term_recall": round(procrustes, 3),
                     "answers_correct_on_sensitive_questions": correct}
    out["chance_level"] = round(15 / len(emb.vectorizer.get_feature_names_out()), 3)
    return out
