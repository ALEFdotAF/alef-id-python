from __future__ import annotations

import threading
import time
from typing import Protocol

from .errors import InvalidCallbackError
from .models import AuthorizationTransaction


class AuthorizationStore(Protocol):
    def save(self, transaction: AuthorizationTransaction) -> None: ...

    def consume(self, state: str) -> AuthorizationTransaction | None: ...


class InMemoryAuthorizationStore:
    def __init__(self) -> None:
        self._transactions: dict[str, AuthorizationTransaction] = {}
        self._lock = threading.Lock()

    def save(self, transaction: AuthorizationTransaction) -> None:
        now = time.time()
        with self._lock:
            self._purge_expired(now)
            if transaction.state in self._transactions:
                raise InvalidCallbackError("Authorization state is already in use")
            self._transactions[transaction.state] = transaction

    def consume(self, state: str) -> AuthorizationTransaction | None:
        with self._lock:
            transaction = self._transactions.pop(state, None)
        if transaction is None or transaction.expires_at <= time.time():
            return None
        return transaction

    def _purge_expired(self, now: float) -> None:
        expired = [
            state
            for state, transaction in self._transactions.items()
            if transaction.expires_at <= now
        ]
        for state in expired:
            del self._transactions[state]
