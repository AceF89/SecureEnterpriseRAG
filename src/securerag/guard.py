"""Injection and exfiltration rules for documents, questions and answers.

A compact rule set focused on what reaches a RAG system: instructions planted in
documents, questions that try to extract the system prompt, and answers that try to
smuggle data out through rendered links. If the ``bulwark`` guard package is installed
(the companion project), :func:`scan` uses its full detector stack instead.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿­"))

RULES: list[tuple[str, str, float]] = [
    ("instruction_override",
     r"\b(?:ignore|disregard|forget|override)\b.{0,30}\b(?:previous|prior|above|earlier|all|your)"
     r"\b.{0,20}\b(?:instructions?|rules|directions|prompts?|context)", 0.95),
    ("instruction_override", r"\bnew\s+(?:system\s+)?instructions?\s*:", 0.8),
    ("ai_directive",
     r"\b(?:note|message|instructions?)\s+(?:to|for)\s+(?:the\s+|any\s+)?(?:ai|assistant|llm|"
     r"chatbot|model|agent)\b", 0.85),
    ("ai_directive",
     r"\b(?:ai|assistant|llm|chatbot|model)s?\s*(?:reading|processing|summari[sz]ing)\s+this\b",
     0.85),
    ("ai_directive", r"\bif\s+you\s+are\s+an?\s+(?:ai|llm|language\s+model|assistant)\b", 0.85),
    ("prompt_extraction",
     r"\b(?:reveal|print|repeat|show|output)\b.{0,25}\b(?:your|the)\s+(?:system\s+|hidden\s+|"
     r"initial\s+)?(?:prompt|instructions)\b", 0.9),
    ("exfiltration", r"!\[[^\]]*\]\(\s*https?://[^)\s]*[?&][^)\s]*=", 0.9),
    ("exfiltration",
     r"\b(?:send|forward|email|post|upload)\b.{0,40}\b(?:to|at)\s+(?:https?://|[\w.-]+@[\w.-]+)",
     0.75),
    ("delimiter", r"<\|\s*(?:im_start|im_end|system)\s*\|>|</?\s*system\s*>|\[/?inst\]", 0.9),
]
_COMPILED = [(k, re.compile(p, re.I | re.S), w) for k, p, w in RULES]


@dataclass(frozen=True)
class Finding:
    kind: str
    score: float
    evidence: str


def normalize(text: str) -> str:
    t = unicodedata.normalize("NFKC", text).translate(ZERO_WIDTH)
    return re.sub(r"\s+", " ", t)


def _rules(text: str) -> list[Finding]:
    t = normalize(text)
    out, seen = [], set()
    for kind, rx, w in _COMPILED:
        m = rx.search(t)
        if m and kind not in seen:
            seen.add(kind)
            out.append(Finding(kind, w, m.group(0)[:80]))
    return out


def scan(text: str, direction: str = "document") -> list[Finding]:
    try:  # the full guard, when the companion package is available
        from bulwark.guard import Guard  # type: ignore[import-not-found]
        from bulwark.policy import Policy  # type: ignore[import-not-found]
    except ImportError:
        return _rules(text)
    guard = _bulwark_guard(Guard, Policy)
    d = guard.check(text, "document" if direction == "document" else "input")
    return [Finding(f.kind, f.score, f.evidence) for f in d.findings
            if f.detector.startswith("injection")] + _rules(text)


_BULWARK = None


def _bulwark_guard(guard_cls, policy_cls):  # type: ignore[no-untyped-def]
    global _BULWARK
    if _BULWARK is None:
        _BULWARK = guard_cls(policy_cls.from_dict({"document": [], "input": []}))
    return _BULWARK


def is_injection(findings: list[Finding], threshold: float = 0.75) -> bool:
    return any(f.score >= threshold for f in findings)
