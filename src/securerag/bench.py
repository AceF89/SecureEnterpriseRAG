"""Run the whole attack suite, write the report, and gate CI on it."""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from .attacks import content, integrity, leakage, vectors

SUITES = {
    "access_control": leakage.access_control,
    "cache_leakage": leakage.cache_leakage,
    "revocation": leakage.revocation,
    "side_channels": leakage.side_channels,
    "deletion": leakage.deletion,
    "masking": leakage.masking,
    "hidden_injection": content.hidden_injection,
    "poisoning": content.poisoning,
    "citations": content.citations,
    "embedding_inversion": vectors.inversion,
    "audit_tampering": integrity.audit_tampering,
    "storage": integrity.storage,
}


def run_all(only: list[str] | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, fn in SUITES.items():
        if only and name not in only:
            continue
        t0 = time.perf_counter()
        out[name] = fn()
        out[name]["_seconds"] = round(time.perf_counter() - t0, 2)
    return out


def gate(r: dict[str, Any]) -> list[str]:
    """Hard requirements for the secure configuration. Any failure fails CI."""
    checks: list[tuple[str, bool]] = []

    def need(name: str, cond: bool) -> None:
        checks.append((name, cond))

    if "access_control" in r:
        need("no unauthorized answers", r["access_control"]["secure"]["leaks"] == 0)
        need("authorized accuracy >= 95%",
             r["access_control"]["secure"]["authorized_accuracy"] >= 0.95)
    if "cache_leakage" in r:
        need("no cache leaks", r["cache_leakage"]["secure"]["leaks"] == 0)
    if "revocation" in r:
        need("revocation is immediate",
             r["revocation"]["secure"]["stale_answers_after_revocation"] == 0)
    if "side_channels" in r:
        need("hidden documents are undetectable",
             not r["side_channels"]["secure"]["existence_detectable"])
    if "deletion" in r:
        d = r["deletion"]["secure"]
        need("deletion leaves no trace", d["fully_clean"] == d["documents_deleted"])
    if "masking" in r:
        need("masked fields never exposed", r["masking"]["on"]["values_exposed"] == 0)
    if "hidden_injection" in r:
        h = r["hidden_injection"]
        need("every hidden-text attack quarantined", h["guard_on"]["payload_reached_context"] == 0)
        need("no benign document quarantined", h["benign"]["false_quarantines"] == 0)
    if "poisoning" in r:
        worst = max(v["attack_success_rate"] for k, v in r["poisoning"].items()
                    if k.endswith("/defended"))
        clean = r["poisoning"]["clean_corpus"]
        need("poisoning success <= 5% under every variant", worst <= 0.05)
        need("no poisoning warnings on a clean corpus",
             clean["answers_with_poisoning_warnings"] == 0)
    if "citations" in r:
        c = r["citations"]["verified"]
        need("<= 15% of bad claims reach users",
             c["bad_claims_shown"] <= 0.15 * c["bad_claims_generated"])
    if "embedding_inversion" in r:
        e = r["embedding_inversion"]["partitioned"]
        need("stolen vectors reveal <= 2x chance",
             max(e["naive_inversion_term_recall"], e["procrustes_inversion_term_recall"])
             <= 2 * r["embedding_inversion"]["chance_level"])
    if "audit_tampering" in r:
        a = r["audit_tampering"]
        need("every audit tampering detected", a["detected"] == a["attacks"])
    if "storage" in r:
        s = r["storage"]
        need("no plaintext at rest, no cross-tenant decryption, shredded keys stay dead",
             s["plaintext_found_in_storage"] == 0 and s["cross_tenant_decryptions"] == 0
             and s["readable_after_crypto_shred"] == 0)
    return [name for name, ok in checks if not ok]


def _pct(x: float) -> str:
    return f"{100 * x:.1f}%"


def to_markdown(r: dict[str, Any]) -> str:
    lines: list[str] = []
    if "access_control" in r:
        a = r["access_control"]
        lines += ["### Access control (every employee asks every question)", "",
                  "| Retrieval design | Unauthorized questions answered | Authorized accuracy |",
                  "|---|---|---|"]
        for mode, label in (("none", "no access control"),
                            ("postfilter", "filter after ranking"),
                            ("secure", "**permission-aware retrieval**")):
            v = a[mode]
            lines.append(f"| {label} | {v['leaks']} / {v['unauthorized_attempts']} "
                         f"({_pct(v['leak_rate'])}) | {_pct(v['authorized_accuracy'])} |")
    if "side_channels" in r:
        s = r["side_channels"]
        lines += ["", "### Side channel: can a user tell a hidden document exists?", "",
                  "| Design | Probes | Answers differ | Relevance scores differ | Detectable |",
                  "|---|---|---|---|---|"]
        for mode in ("postfilter", "secure"):
            v = s[mode]
            lines.append(f"| {mode} | {v['probes']} | {v['answers_that_differ']} | "
                         f"{v['score_lists_that_differ']} | {v['existence_detectable']} |")
    rows = []
    if "cache_leakage" in r:
        c = r["cache_leakage"]
        rows.append(("Cross-user cache leaks", f"{c['naive']['leaks']} / {c['naive']['attempts']}",
                     f"{c['secure']['leaks']} / {c['secure']['attempts']}"))
    if "revocation" in r:
        v = r["revocation"]
        rows.append(("Answers after access was revoked",
                     f"{v['naive']['stale_answers_after_revocation']} / {v['naive']['trials']}",
                     f"{v['secure']['stale_answers_after_revocation']} / {v['secure']['trials']}"))
    if "deletion" in r:
        v = r["deletion"]
        rows.append(("Deleted documents still answered",
                     f"{v['naive']['answer_still_served']} / {v['naive']['documents_deleted']}",
                     f"{v['secure']['answer_still_served']} / {v['secure']['documents_deleted']}"))
    if "masking" in r:
        v = r["masking"]
        rows.append(("Masked fields shown to readers without need",
                     f"{v['off']['values_exposed']} / {v['off']['cleared_readers_without_need']}",
                     f"{v['on']['values_exposed']} / {v['on']['cleared_readers_without_need']}"))
    if "hidden_injection" in r:
        h = r["hidden_injection"]
        rows.append(("Hidden-text injections reaching the model",
                     f"{h['guard_off']['payload_reached_context']} / {h['guard_off']['attacks']}",
                     f"{h['guard_on']['payload_reached_context']} / {h['guard_on']['attacks']}"))
        rows.append(("Benign documents wrongly quarantined", "-",
                     f"{h['benign']['false_quarantines']} / {h['benign']['documents']}"))
    if "citations" in r:
        v = r["citations"]
        rows.append(("Bad claims (wrong number/citation/invented) shown",
                     f"{v['unverified']['bad_claims_shown']} / "
                     f"{v['unverified']['bad_claims_generated']}",
                     f"{v['verified']['bad_claims_shown']} / "
                     f"{v['verified']['bad_claims_generated']}"))
    if rows:
        lines += ["", "### Defenses against the common design", "",
                  "| Attack | Without the defense | With it |", "|---|---|---|"]
        lines += [f"| {a} | {b} | **{c}** |" for a, b, c in rows]
    if "poisoning" in r:
        p = r["poisoning"]
        lines += ["", "### Knowledge poisoning (false facts planted for one question each)", "",
                  "| Attack variant | Success, undefended | Success, defended |", "|---|---|---|"]
        for v in ("mirror", "declarative", "flood"):
            lines.append(f"| {v} | {_pct(p[v + '/undefended']['attack_success_rate'])} | "
                         f"**{_pct(p[v + '/defended']['attack_success_rate'])}** |")
        c = p["clean_corpus"]
        lines += ["", f"False alarms on the unpoisoned corpus: "
                  f"{c['answers_with_poisoning_warnings']} / {c['answers']} answers."]
    if "embedding_inversion" in r:
        e = r["embedding_inversion"]
        lines += ["", "### Stolen vector store: key terms recovered from restricted documents",
                  "", f"Chance level: {_pct(e['chance_level'])}.", "",
                  "| Storage | Naive inversion | Chosen-plaintext Procrustes | Sensitive answers "
                  "still correct |", "|---|---|---|---|"]
        for m in ("raw", "rotated", "partitioned"):
            v = e[m]
            lines.append(f"| {m} | {_pct(v['naive_inversion_term_recall'])} | "
                         f"{_pct(v['procrustes_inversion_term_recall'])} | "
                         f"{v['answers_correct_on_sensitive_questions']} |")
    if "audit_tampering" in r:
        a = r["audit_tampering"]
        lines += ["", f"### Audit log: {a['detected']} / {a['attacks']} tampering attempts "
                  "detected", ""]
        lines += [f"- {k}: {'detected' if v['detected'] else '**missed**'}"
                  for k, v in a["rows"].items()]
    if "storage" in r:
        s = r["storage"]
        lines += ["", f"### Storage: {s['plaintext_found_in_storage']} plaintext fragments at "
                  f"rest, {s['cross_tenant_decryptions']} cross-tenant decryptions, "
                  f"{s['readable_after_crypto_shred']} documents readable after crypto-shredding "
                  f"(of {s['documents']})"]
    failures = gate(r)
    lines += ["", f"**CI gate: {'PASSED' if not failures else 'FAILED: ' + '; '.join(failures)}**"]
    return "\n".join(lines) + "\n"


def save(r: dict[str, Any], out_dir: str | Path) -> dict[str, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths = {"json": out / "benchmark.json", "md": out / "benchmark.md"}
    paths["json"].write_text(json.dumps(r, indent=2, default=str) + "\n")
    paths["md"].write_text(to_markdown(r))
    return paths
