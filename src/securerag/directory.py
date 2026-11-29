"""The user directory: the single source of truth for who belongs to which group.

Principals are resolved from here on *every* request, never from claims baked into a
token or a session, so revoking access takes effect on the next request. Every change
bumps an epoch that is part of every cache key: a cached answer computed under the old
permissions can never be served under the new ones.
"""
from __future__ import annotations

import threading
from dataclasses import replace

from .model import Principal


class UnknownPrincipal(KeyError):
    pass


class Directory:
    def __init__(self, principals: list[Principal]) -> None:
        self._users = {p.user_id: p for p in principals}
        self._lock = threading.Lock()
        self.epoch = 0

    def get(self, user_id: str) -> Principal:
        try:
            return self._users[user_id]
        except KeyError:
            raise UnknownPrincipal(user_id) from None

    def _update(self, user_id: str, **changes: object) -> Principal:
        with self._lock:
            p = replace(self.get(user_id), **changes)  # type: ignore[arg-type]
            self._users[user_id] = p
            self.epoch += 1
            return p

    def revoke_group(self, user_id: str, group: str) -> Principal:
        return self._update(user_id, groups=self.get(user_id).groups - {group})

    def grant_group(self, user_id: str, group: str) -> Principal:
        return self._update(user_id, groups=self.get(user_id).groups | {group})

    def set_clearance(self, user_id: str, clearance: str) -> Principal:
        return self._update(user_id, clearance=clearance)

    def disable(self, user_id: str) -> None:
        with self._lock:
            self._users.pop(user_id, None)
            self.epoch += 1

    def users(self) -> list[Principal]:
        return list(self._users.values())
