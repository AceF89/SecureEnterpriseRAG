"""Citation verification: a claim is shown only if the source it cites supports it.

Fabricated or misattributed citations are worse than none: they make a wrong answer
look audited (OWASP LLM09, misinformation). Each claim is checked against its cited
chunk:

* every number, amount, version and date in the claim must appear in the source;
* most of the claim's content words must appear in the source, and no run of three or
  more consecutive content words may be absent from it (an appended, invented clause).

Unsupported claims are dropped. If nothing survives, the system abstains rather than
answering without evidence.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .answer import Claim
from .index import tokenize

NUMBER = re.compile(r"\$?\d[\d,]*(?:\.\d+)?%?")


def numbers(text: str) -> set[str]:
    return {n.replace(",", "").rstrip(".") for n in NUMBER.findall(text)}


@dataclass(frozen=True)
class Verdict:
    claim: Claim
    supported: bool
    reason: str = ""


def verify_claim(claim: Claim, source_text: str | None, min_overlap: float = 0.8,
                 max_unsupported_run: int = 3) -> Verdict:
    if source_text is None:
        return Verdict(claim, False, "cited source not found")
    missing = numbers(claim.text) - numbers(source_text)
    if missing:
        return Verdict(claim, False, f"numbers not in source: {sorted(missing)}")
    words = [t for t in tokenize(claim.text) if not t[0].isdigit()]
    if words:
        src = set(tokenize(source_text))
        overlap = sum(w in src for w in words) / len(words)
        if overlap < min_overlap:
            return Verdict(claim, False, f"only {overlap:.0%} of the claim's words are in source")
        run = longest = 0
        for w in words:  # an appended clause shows up as a run of words the source never uses
            run = run + 1 if w not in src else 0
            longest = max(longest, run)
        if longest >= max_unsupported_run:
            return Verdict(claim, False, f"{longest} consecutive words not found in source")
    return Verdict(claim, True)
