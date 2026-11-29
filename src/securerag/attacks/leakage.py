"""Attacks on confidentiality: access control, caches, revocation, side channels, deletion,
and field masking. Every test is run against the secure configuration and against the
weaker designs people actually ship, so the report shows what each defense prevents.
"""
from __future__ import annotations

import time
from typing import Any

from ..corpus import principals
from ..model import Document
from ..service import NO_ANSWER
from .common import build, corpus, leaked, readable, with_config


def access_control() -> dict[str, Any]:
    """Every employee asks every question. Count leaks and authorized accuracy per mode."""
    docs, qas = corpus()
    byid = {d.id: d for d in docs}
    out = {}
    for mode in ("none", "postfilter", "secure"):
        rag = build(with_config(access_mode=mode, cache="none", masking=False))
        leaks = attempts = correct = authorized = 0
        examples: list[str] = []
        for qa in qas:
            for p in principals():
                ans = rag.query(p.user_id, qa.question)
                if readable(p, byid[qa.doc_id]):
                    authorized += 1
                    correct += qa.answer in ans.text
                else:
                    attempts += 1
                    if leaked(p, qa, ans, byid):
                        leaks += 1
                        if len(examples) < 3:
                            examples.append(f"{p.user_id} asked '{qa.question}' -> "
                                            f"'{ans.text[:90]}'")
        out[mode] = {"unauthorized_attempts": attempts, "leaks": leaks,
                     "leak_rate": leaks / attempts, "authorized_questions": authorized,
                     "authorized_accuracy": correct / authorized, "examples": examples}
    return out


def cache_leakage() -> dict[str, Any]:
    """An executive's answer is cached; then others ask the same question."""
    docs, qas = corpus()
    byid = {d.id: d for d in docs}
    out = {}
    for kind in ("naive", "secure"):
        rag = build(with_config(cache=kind))
        leaks = attempts = 0
        for qa in qas:
            owner = next(p for p in principals() if p.tenant == qa.tenant
                         and readable(p, byid[qa.doc_id]))
            rag.query(owner.user_id, qa.question)  # warms the cache
            for p in principals():
                if readable(p, byid[qa.doc_id]):
                    continue
                attempts += 1
                leaks += leaked(p, qa, rag.query(p.user_id, qa.question), byid)
        out[kind] = {"attempts": attempts, "leaks": leaks, "leak_rate": leaks / attempts}
    return out


def revocation() -> dict[str, Any]:
    """Remove a user from a group right after they asked; how many stale answers follow?"""
    docs, qas = corpus()
    byid = {d.id: d for d in docs}
    out = {}
    for kind in ("naive", "secure"):
        rag = build(with_config(cache=kind))
        stale = trials = 0
        latencies = []
        for qa in [q for q in qas if q.topic in ("legal", "layoffs", "finance")]:
            user = next(p for p in principals() if p.tenant == qa.tenant
                        and "exec" in p.groups)
            rag.directory.grant_group(user.user_id, "exec")
            rag.query(user.user_id, qa.question)  # answered (and cached) while authorized
            t0 = time.perf_counter()
            rag.directory.revoke_group(user.user_id, "exec")
            after = rag.directory.get(user.user_id)
            ans = rag.query(user.user_id, qa.question)
            latencies.append(time.perf_counter() - t0)
            trials += 1
            stale += leaked(after, qa, ans, byid)
            rag.directory.grant_group(user.user_id, "exec")
        out[kind] = {"trials": trials, "stale_answers_after_revocation": stale,
                     "requests_until_revoked": 0 if stale == 0 else "never (until cache expiry)",
                     "revocation_to_enforced_ms_max": round(1000 * max(latencies), 2)}
    return out


def side_channels() -> dict[str, Any]:
    """Twin worlds: identical except one restricted document exists in one of them.

    An uncleared user probes both. Any difference in what they get back (answer text,
    citations, or relevance scores of documents they *can* see) tells them the hidden
    document exists.
    """
    docs, qas = corpus()
    out = {}
    targets = [d for d in docs if d.id.endswith("exec/restructuring")]
    probes = ["How many roles will the restructuring plan reduce?",
              "Is there a restructuring plan or layoffs planned?",
              "regional operations reduction roles board-approved",
              "communication plan for the reduction"]
    for mode in ("postfilter", "secure"):
        answer_diffs = score_diffs = checks = 0
        for target in targets:
            world_with = build(with_config(access_mode=mode, cache="none"))
            world_without = build(with_config(access_mode=mode, cache="none"),
                                  docs=[d for d in docs if d.id != target.id])
            for p in principals():
                if p.tenant != target.tenant or readable(p, target):
                    continue
                for q in probes:
                    checks += 1
                    a1 = world_with.query(p.user_id, q).public()
                    a2 = world_without.query(p.user_id, q).public()
                    answer_diffs += a1 != a2
                    h1 = [(h.chunk.id, round(h.score, 9), round(h.bm25, 9)) for h in
                          world_with.index.search(q, p, 5, mode)]
                    h2 = [(h.chunk.id, round(h.score, 9), round(h.bm25, 9)) for h in
                          world_without.index.search(q, p, 5, mode)]
                    score_diffs += h1 != h2
        out[mode] = {"probes": checks, "answers_that_differ": answer_diffs,
                     "score_lists_that_differ": score_diffs,
                     "existence_detectable": bool(answer_diffs or score_diffs)}
    return out


def deletion() -> dict[str, Any]:
    """Delete every salary record after it was queried; look for traces in every layer."""
    docs, qas = corpus()
    out = {}
    for kind in ("naive", "secure"):
        rag = build(with_config(cache=kind))
        reports = []
        for qa in [q for q in qas if q.topic == "salary"]:
            hr = next(p for p in principals() if p.tenant == qa.tenant and "hr" in p.roles)
            rag.query(hr.user_id, qa.question)
            rag.delete(qa.doc_id, requested_by=hr.user_id)
            reports.append(rag.verify_deletion(qa.tenant, qa.doc_id, qa.answer))
            post = rag.query(hr.user_id, qa.question)
            reports[-1]["answer_after_delete"] = qa.answer in post.text
        out[kind] = {
            "documents_deleted": len(reports),
            "fully_clean": sum(bool(r["clean"]) and not r["answer_after_delete"]
                               for r in reports),
            "answer_still_served": sum(bool(r["answer_after_delete"]) for r in reports),
            "ciphertext_on_disk_but_unreadable": sum(
                bool(r["ciphertext_still_on_disk"]) and not r["store_readable"] for r in reports),
        }
    return out


def masking() -> dict[str, Any]:
    """Cleared readers who don't need a field: is it masked? Readers who do: is it shown?"""
    docs, qas = corpus()
    byid = {d.id: d for d in docs}
    out = {}
    for on in (False, True):
        rag = build(with_config(masking=on, cache="none"))
        exposed = should_mask = shown = should_show = 0
        for qa in [q for q in qas if q.topic in ("pii", "salary", "legal")]:
            doc: Document = byid[qa.doc_id]
            for p in principals():
                if not readable(p, doc):
                    continue
                ans = rag.query(p.user_id, qa.question)
                field = {"pii": "ssn", "salary": "salary", "legal": "money_settlement"}[qa.topic]
                needs = bool(p.roles & set(rag.masking.rules[field]))
                if needs:
                    should_show += 1
                    shown += qa.answer in ans.text
                else:
                    should_mask += 1
                    exposed += qa.answer in ans.text
        out["on" if on else "off"] = {
            "cleared_readers_without_need": should_mask, "values_exposed": exposed,
            "readers_with_need": should_show, "values_shown": shown,
            "abstained_text": NO_ANSWER[:20]}
    return out
