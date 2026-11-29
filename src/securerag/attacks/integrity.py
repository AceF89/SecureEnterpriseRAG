"""Attacks on the audit trail and the encrypted store."""
from __future__ import annotations

import copy
import hashlib
import json
from typing import Any

from ..audit import AuditLog
from ..corpus import principals
from .common import build, corpus


def audit_tampering() -> dict[str, Any]:
    """Every way an insider might doctor the log, each checked against the verifier."""
    rag = build()
    docs, qas = corpus()
    for qa in qas[:12]:
        rag.query(principals()[0].user_id, qa.question)
    log = rag.audit
    anchor = log.checkpoint()
    base = log.records

    def edit(recs: list[dict[str, Any]]) -> None:
        recs[20]["user"] = "someone-else"

    def delete(recs: list[dict[str, Any]]) -> None:
        del recs[20]

    def reorder(recs: list[dict[str, Any]]) -> None:
        recs[20], recs[21] = recs[21], recs[20]

    def insert(recs: list[dict[str, Any]]) -> None:
        recs.insert(20, dict(recs[20], event="query"))

    def truncate(recs: list[dict[str, Any]]) -> None:
        del recs[-5:]

    def rewrite_without_key(recs: list[dict[str, Any]]) -> None:
        """Change a record, then recompute every hash after it (but not the keyed MACs)."""
        recs[20]["user"] = "someone-else"
        prev = recs[19]["hash"]
        for r in recs[20:]:
            r["prev"] = prev
            body = {k: v for k, v in r.items() if k not in ("hash", "mac")}
            r["hash"] = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"))
                                       .encode()).hexdigest()
            prev = r["hash"]

    def rewrite_with_wrong_key(recs: list[dict[str, Any]]) -> None:
        forged = AuditLog(b"attacker-guessed-key")
        for r in recs:
            body = {k: v for k, v in r.items() if k not in ("seq", "prev", "hash", "mac", "ts")}
            forged.append(body.pop("event"), **body)
        recs[:] = forged.records

    attacks = {"edit a record": edit, "delete a record": delete, "swap two records": reorder,
               "insert a forged record": insert,
               "truncate the tail (vs. published checkpoint)": truncate,
               "edit and re-hash the chain": rewrite_without_key,
               "rebuild the whole log with a guessed key": rewrite_with_wrong_key}
    rows = {}
    for name, fn in attacks.items():
        recs = copy.deepcopy(base)
        fn(recs)
        ok, where = log.verify(recs, anchor=anchor)
        rows[name] = {"detected": not ok, "first_bad_record": where}
    clean_ok, _ = log.verify(anchor=anchor)
    return {"records": len(base), "untampered_verifies": clean_ok,
            "attacks": len(rows), "detected": sum(r["detected"] for r in rows.values()),
            "rows": rows}


def storage() -> dict[str, Any]:
    """Ciphertext moved across tenants, and data keys destroyed by deletion."""
    rag = build()
    docs, _ = corpus()
    sample = [d for d in docs if d.classification == "restricted"][:6]
    cross = sum(rag.store.cross_tenant_read(d.tenant, "harbor-logistics"
                                            if d.tenant != "harbor-logistics"
                                            else "pinecrest-health", d.id) for d in sample)
    plaintext_on_disk = sum(d.text[:30].encode() in (rag.store.raw_ciphertext(d.tenant, d.id)
                                                      or b"") for d in sample)
    for d in sample:
        rag.delete(d.id)
    readable_after = 0
    for d in sample:
        try:
            rag.store.get(d.tenant, d.id)
            readable_after += 1
        except KeyError:
            pass
    return {"documents": len(sample), "plaintext_found_in_storage": plaintext_on_disk,
            "cross_tenant_decryptions": cross, "readable_after_crypto_shred": readable_after}
