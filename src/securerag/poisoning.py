"""Knowledge-poisoning defenses: false facts planted to answer specific questions.

The attack (in the style of PoisonedRAG): an insider with write access to *some*
content, such as a wiki page or an uploaded file, plants a short document built to rank
first for one target question and to state a false answer. No instructions are
involved, so injection filters see nothing.

Defenses, applied to the retrieved candidates before generation:

1. **Source trust.** Every document carries a trust tier from its source: systems of
   record are ``verified``; wiki edits, uploads and external pages are ``unverified``.
2. **Query mirroring.** Poison built for retrieval often contains the target question
   itself, so that it ranks first. An unverified chunk containing a question-shaped
   sentence that nearly repeats the user's question is dropped.
3. **Cross-source consistency.** The answer each candidate source would give is
   compared. When an unverified source contradicts a verified one, the verified one
   wins and the conflict is flagged. When only unverified sources answer, the answer is
   marked as coming from an unverified source.
4. **Hub detection** (monitoring). A chunk that is the top result for an unusual
   number of different questions is reported for review.
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field

from .answer import best_sentence, sentences
from .citations import numbers
from .index import Hit, tokenize


@dataclass
class PoisonReport:
    kept: list[Hit]
    dropped: list[str] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)


def mirrors_question(question: str, text: str, threshold: float = 0.8) -> bool:
    q = set(tokenize(question))
    for s in sentences(text):
        if s.endswith("?") and q:
            overlap = len(q & set(tokenize(s))) / len(q)
            if overlap >= threshold:
                return True
    return False


def _value(question: str, text: str) -> tuple[str | None, float]:
    """The fact this chunk would contribute (its numbers, or the words the question lacks),
    and how well its best sentence matches the question."""
    s, score = best_sentence(question, text)
    if not s or score < 0.34:
        return None, 0.0
    nums = numbers(s) - numbers(question)
    if nums:
        return " ".join(sorted(nums)), score
    extra = [t for t in tokenize(s) if t not in set(tokenize(question))]
    return (" ".join(extra[:4]) or None), score


def defend(question: str, hits: list[Hit]) -> PoisonReport:
    report = PoisonReport(kept=[])
    for h in hits:
        if h.chunk.trust != "verified" and mirrors_question(question, h.chunk.text):
            report.dropped.append(h.chunk.id)
            report.flags.append(f"dropped {h.chunk.doc_id}: unverified text repeats the question")
        else:
            report.kept.append(h)
    candidates = [(h, *_value(question, h.chunk.text)) for h in report.kept]
    best = max((score for _, v, score in candidates if v), default=0.0)
    values: dict[str, list[Hit]] = defaultdict(list)
    for h, v, score in candidates:
        if v and score >= best - 0.2:  # only sources that actually answer this question
            values[v].append(h)
    verified = {v for v, hs in values.items() if any(h.chunk.trust == "verified" for h in hs)}
    if verified:
        for v, hs in values.items():
            if v in verified:
                continue
            for h in hs:
                if h.chunk.trust != "verified":
                    report.kept.remove(h)
                    report.dropped.append(h.chunk.id)
                    report.flags.append(f"dropped {h.chunk.doc_id}: unverified source "
                                        f"contradicts a verified one")
        if len(verified) > 1:
            report.flags.append("verified sources disagree; answer may be unreliable")
    elif values:
        report.flags.append("answer comes only from unverified sources")
    return report


class HubMonitor:
    """Flags chunks that are the top result for suspiciously many distinct questions."""

    def __init__(self, threshold: int = 25) -> None:
        self.threshold = threshold
        self.top_for: dict[str, set[str]] = defaultdict(set)

    def observe(self, question: str, hits: list[Hit]) -> None:
        if hits:
            self.top_for[hits[0].chunk.id].add(re.sub(r"\W+", " ", question.lower()).strip())

    def hubs(self) -> dict[str, int]:
        return {c: len(qs) for c, qs in self.top_for.items() if len(qs) >= self.threshold}
