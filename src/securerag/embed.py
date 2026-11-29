"""Embeddings, and how to store them so a stolen vector store doesn't give the text back.

An embedding looks like an opaque list of numbers, but it isn't: anyone who has the
embedding *model* (off-the-shelf models are public) can invert vectors back towards the
words that produced them. A leaked vector database is a leaked document set.

Here the embedder is a public LSA model (TF-IDF -> truncated SVD) fitted on a public
background corpus, so it inverts exactly: ``x_hat = components.T @ v`` recovers the
document's strongest terms. Three storage modes are compared by the attack suite:

* ``raw``         -- vectors stored as produced (the common default);
* ``rotated``     -- one secret orthogonal rotation per tenant. Cosine similarity is
  preserved (so search is unchanged), but naive inversion fails. *However*, anyone who
  knows a handful of (text, stored vector) pairs, for example public documents in the
  same index, can recover the rotation with orthogonal Procrustes and undo it;
* ``partitioned`` -- a different secret rotation per (tenant, classification). Public
  documents only reveal the public rotation; the restricted partition's rotation shares
  no known pairs. Queries are rotated once per accessible partition.

Optional Gaussian noise trades a little retrieval quality for extra protection.
"""
from __future__ import annotations

import hashlib

import numpy as np
from sklearn.decomposition import TruncatedSVD
from sklearn.feature_extraction.text import TfidfVectorizer

from .crypto import KeyManager


class PublicEmbedder:
    """An LSA embedder standing in for an off-the-shelf (public) embedding model."""

    def __init__(self, dim: int = 96, seed: int = 0) -> None:
        self.vectorizer = TfidfVectorizer(stop_words="english", sublinear_tf=True,
                                          token_pattern=r"(?u)\b[a-zA-Z][a-zA-Z]+\b")
        self.svd = TruncatedSVD(n_components=dim, random_state=seed)
        self.dim = dim

    def fit(self, texts: list[str]) -> PublicEmbedder:
        x = self.vectorizer.fit_transform(texts)
        self.svd.fit(x)
        self.dim = self.svd.components_.shape[0]
        return self

    def embed(self, texts: list[str]) -> np.ndarray:
        v = self.svd.transform(self.vectorizer.transform(texts))
        norms = np.linalg.norm(v, axis=1, keepdims=True)
        return v / np.where(norms == 0, 1, norms)

    def invert(self, vectors: np.ndarray, top: int = 10) -> list[list[str]]:
        """The inversion attack: project back to vocabulary space, keep the strongest terms."""
        vocab = self.vectorizer.get_feature_names_out()
        scores = vectors @ self.svd.components_
        return [[str(vocab[i]) for i in np.argsort(-row)[:top]] for row in scores]


def _orthogonal(seed: bytes, dim: int) -> np.ndarray:
    rng = np.random.default_rng(int.from_bytes(hashlib.sha256(seed).digest()[:8], "big"))
    q, r = np.linalg.qr(rng.normal(size=(dim, dim)))
    return q * np.sign(np.diag(r))


class VectorProtector:
    """Applies the storage mode: raw, per-tenant rotation, or per-partition rotation."""

    def __init__(self, keys: KeyManager, dim: int, mode: str = "partitioned",
                 noise: float = 0.0) -> None:
        if mode not in ("raw", "rotated", "partitioned"):
            raise ValueError(f"unknown vector protection mode {mode!r}")
        self.keys, self.dim, self.mode, self.noise = keys, dim, mode, noise
        self._cache: dict[str, np.ndarray] = {}

    def _rotation(self, tenant: str, classification: str) -> np.ndarray | None:
        if self.mode == "raw":
            return None
        label = tenant if self.mode == "rotated" else f"{tenant}/{classification}"
        if label not in self._cache:
            self._cache[label] = _orthogonal(self.keys.secret(f"rotation:{label}"), self.dim)
        return self._cache[label]

    def protect(self, v: np.ndarray, tenant: str, classification: str,
                rng: np.random.Generator | None = None) -> np.ndarray:
        r = self._rotation(tenant, classification)
        out = v if r is None else v @ r.T
        if self.noise:
            rng = rng or np.random.default_rng()
            out = out + rng.normal(scale=self.noise / np.sqrt(self.dim), size=out.shape)
            out = out / np.linalg.norm(out, axis=-1, keepdims=True)
        return out

    def query(self, q: np.ndarray, tenant: str, classification: str) -> np.ndarray:
        """Rotate a query into a partition's space (inner products are preserved)."""
        r = self._rotation(tenant, classification)
        return q if r is None else q @ r.T
