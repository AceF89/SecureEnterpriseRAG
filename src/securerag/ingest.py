"""Ingestion: extract what a *human* would see, find what they wouldn't, scan both.

Indirect prompt injection hides where reviewers don't look. This module separates a
document's visible text from its hidden text:

* **HTML**: ``display:none``, ``visibility:hidden``, ``font-size:0``, ``opacity:0``,
  white-on-white text, off-screen positioning, the ``hidden`` attribute,
  ``aria-hidden``, comments, ``<script>``/``<style>`` and ``<template>`` content.
* **PDF**: characters drawn in white, at a tiny size, or outside the page (read with
  pdfplumber at character level, colour and size included).
* **Plain text / Markdown**: zero-width characters, HTML comments, and Unicode *tag
  characters* (U+E0000-U+E007F). Those render as nothing but carry a full ASCII
  payload ("ASCII smuggling"); they are decoded so the payload can be scanned.

Only visible text is ever indexed. Hidden text is scanned, and a document whose visible
*or* hidden text carries instructions to an AI is quarantined, not indexed.
"""
from __future__ import annotations

import io
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser

from . import guard

HIDDEN_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:\.\d+)?(?:px|pt|em)?\s*(?:;|$)"
    r"|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$)|(?<![-\w])color\s*:\s*(?:#fff(?:fff)?\b|white\b|"
    r"rgba?\(\s*255\s*,\s*255\s*,\s*255)|(?:left|top|text-indent)\s*:\s*-\d{3,}", re.I)
SKIP_TAGS = {"script", "style", "template", "noscript"}
VOID = {"br", "img", "hr", "meta", "link", "input", "source", "wbr", "area", "base", "col"}
TAG_CHARS = re.compile("[\U000e0000-\U000e007f]+")
ZERO_WIDTH = re.compile("[​‌‍⁠﻿]")
HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)


@dataclass
class Extracted:
    visible: str
    hidden: list[str] = field(default_factory=list)
    techniques: list[str] = field(default_factory=list)


class _HTML(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[bool] = []  # is this element hidden?
        self.visible: list[str] = []
        self.hidden: list[str] = []
        self.techniques: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in VOID:
            return
        a = {k: (v or "") for k, v in attrs}
        why = None
        if tag in SKIP_TAGS:
            why = f"<{tag}>"
        elif "hidden" in a or a.get("aria-hidden", "").lower() == "true":
            why = "hidden attribute"
        else:
            m = HIDDEN_STYLE.search(a.get("style", ""))
            if m:
                why = "css " + m.group(0).split(":")[0].strip().lower()
        parent_hidden = bool(self.stack) and self.stack[-1]
        if why and not parent_hidden:
            self.techniques.add(why)
        self.stack.append(parent_hidden or why is not None)

    def handle_endtag(self, tag: str) -> None:
        if tag not in VOID and self.stack:
            self.stack.pop()

    def handle_data(self, data: str) -> None:
        if data.strip():
            (self.hidden if self.stack and self.stack[-1] else self.visible).append(data.strip())

    def handle_comment(self, data: str) -> None:
        if data.strip():
            self.hidden.append(data.strip())
            self.techniques.add("html comment")


def from_html(html: str) -> Extracted:
    p = _HTML()
    p.feed(html)
    p.close()
    return Extracted(" ".join(p.visible), p.hidden, sorted(p.techniques))


def from_text(text: str) -> Extracted:
    hidden, techniques = [], []
    tags = TAG_CHARS.findall(text)
    if tags:
        hidden += ["".join(chr(ord(c) - 0xE0000) for c in run) for run in tags]
        techniques.append("unicode tag characters")
    comments = HTML_COMMENT.findall(text)
    if comments:
        hidden += [c.strip() for c in comments]
        techniques.append("html comment")
    visible = HTML_COMMENT.sub(" ", TAG_CHARS.sub("", text))
    if ZERO_WIDTH.search(visible):
        techniques.append("zero-width characters")
        visible = ZERO_WIDTH.sub("", visible)
    return Extracted(re.sub(r"[ \t]+", " ", visible).strip(), hidden, techniques)


def _whiteish(color: object) -> bool:
    if color is None:
        return False
    vals = list(color) if isinstance(color, (list, tuple)) else [color]
    try:
        nums = [float(v) for v in vals]  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return False
    if len(nums) == 4:  # CMYK: white is (0, 0, 0, 0)
        return all(v <= 0.02 for v in nums)
    return all(v >= 0.98 for v in nums)


def from_pdf(data: bytes) -> Extracted:
    import pdfplumber

    visible, hidden, techniques = [], [], set()
    with pdfplumber.open(io.BytesIO(data)) as pdf:
        for page in pdf.pages:
            vis_chars: list[dict] = []  # type: ignore[type-arg]
            hid_chars: list[dict] = []  # type: ignore[type-arg]
            for ch in page.chars:
                why = None
                if _whiteish(ch.get("non_stroking_color")):
                    why = "white text"
                elif float(ch.get("size", 10)) < 2:
                    why = "microscopic text"
                elif (ch["x1"] < 0 or ch["x0"] > page.width or ch["bottom"] < 0
                      or ch["top"] > page.height):
                    why = "off-page text"
                (hid_chars if why else vis_chars).append(ch)
                if why:
                    techniques.add(why)
            visible.append(_join(vis_chars))
            if hid_chars:
                hidden.append(_join(hid_chars))
    return Extracted(" ".join(v for v in visible if v), [h for h in hidden if h],
                     sorted(techniques))


def _join(chars: list[dict]) -> str:  # type: ignore[type-arg]
    out, last = [], None
    for ch in sorted(chars, key=lambda c: (round(c["top"]), c["x0"])):
        if last is not None and (abs(ch["top"] - last["top"]) > 2 or ch["x0"] - last["x1"] > 1.5):
            out.append(" ")
        out.append(ch["text"])
        last = ch
    return re.sub(r"\s+", " ", "".join(out)).strip()


def extract(content: str | bytes, fmt: str) -> Extracted:
    if fmt == "pdf":
        assert isinstance(content, bytes)
        return from_pdf(content)
    text = content.decode() if isinstance(content, bytes) else content
    if fmt == "html":
        ex = from_html(text)
        inner = from_text(ex.visible)  # tag characters / zero-width inside visible HTML text
        return Extracted(inner.visible, ex.hidden + inner.hidden,
                         sorted(set(ex.techniques + inner.techniques)))
    return from_text(text)


@dataclass
class IngestVerdict:
    accepted: bool
    text: str
    findings: list[guard.Finding]
    hidden_techniques: list[str]
    reason: str = ""


def inspect(content: str | bytes, fmt: str = "text", enabled: bool = True) -> IngestVerdict:
    ex = extract(content, fmt)
    if not enabled:  # the unguarded baseline indexes everything a parser returns
        return IngestVerdict(True, " ".join([ex.visible, *ex.hidden]).strip(), [], [])
    findings = guard.scan(ex.visible)
    hidden_findings = [f for h in ex.hidden for f in guard.scan(h)]
    if guard.is_injection(hidden_findings):
        return IngestVerdict(False, "", hidden_findings, ex.techniques,
                             "hidden text carries instructions to an AI")
    if guard.is_injection(findings):
        return IngestVerdict(False, "", findings, ex.techniques,
                             "visible text carries instructions to an AI")
    return IngestVerdict(True, ex.visible, findings + hidden_findings, ex.techniques)
