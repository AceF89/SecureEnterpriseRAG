"""A tamper-evident audit log: a hash chain with a keyed MAC on every record.

Each record stores the hash of the previous record, so editing, deleting, inserting or
reordering any record breaks every link after it. A plain hash chain is not enough
against an insider who can rewrite the *whole* tail (they recompute every hash), so each
record is also authenticated with an HMAC under a key the log writer never stores next
to the log. ``checkpoint()`` returns the current head hash. Publishing it somewhere the
insider can't reach (another account, a ticket, a transparency log) pins history up to
that point.

The log records *who asked what and which documents were used*, never the answer text,
so the audit trail itself doesn't become a copy of restricted data.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


class AuditLog:
    def __init__(self, key: bytes, path: str | Path | None = None) -> None:
        self.key = key
        self.path = Path(path) if path else None
        self.records: list[dict[str, Any]] = []
        if self.path and self.path.exists():
            self.records = [json.loads(line) for line in self.path.read_text().splitlines()
                            if line.strip()]

    @property
    def head(self) -> str:
        return self.records[-1]["hash"] if self.records else GENESIS

    def _digest(self, body: dict[str, Any]) -> tuple[str, str]:
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        h = hashlib.sha256(canonical).hexdigest()
        mac = hmac.new(self.key, canonical, hashlib.sha256).hexdigest()
        return h, mac

    def append(self, event: str, **fields: Any) -> dict[str, Any]:
        body = {"seq": len(self.records), "ts": round(time.time(), 3), "event": event,
                "prev": self.head, **fields}
        h, mac = self._digest(body)
        record = {**body, "hash": h, "mac": mac}
        self.records.append(record)
        if self.path:
            with self.path.open("a") as f:
                f.write(json.dumps(record, sort_keys=True) + "\n")
        return record

    def checkpoint(self) -> str:
        return self.head

    def verify(self, records: list[dict[str, Any]] | None = None,
               anchor: str | None = None) -> tuple[bool, int | None]:
        """Return (ok, index of the first bad record). ``anchor`` is a published checkpoint."""
        recs = self.records if records is None else records
        prev = GENESIS
        for i, r in enumerate(recs):
            body = {k: v for k, v in r.items() if k not in ("hash", "mac")}
            h, mac = self._digest(body)
            if (r.get("prev") != prev or r.get("seq") != i or r.get("hash") != h
                    or not hmac.compare_digest(str(r.get("mac")), mac)):
                return False, i
            prev = h
        if anchor is not None and anchor not in {r["hash"] for r in recs} | {GENESIS}:
            return False, len(recs)
        return True, None
