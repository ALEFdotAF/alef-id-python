import time

import pytest

from alef_id import AuthorizationTransaction, InMemoryAuthorizationStore, InvalidCallbackError


def transaction(
    *, state: str = "state", expires_at: float | None = None
) -> AuthorizationTransaction:
    return AuthorizationTransaction(
        state=state,
        nonce="nonce",
        code_verifier="a" * 43,
        redirect_uri="https://client.test/callback",
        scopes=("openid",),
        expires_at=time.time() + 60 if expires_at is None else expires_at,
    )


def test_store_consumes_each_transaction_once() -> None:
    store = InMemoryAuthorizationStore()
    store.save(transaction())

    consumed = store.consume("state")

    assert consumed is not None
    assert consumed.nonce == "nonce"
    assert store.consume("state") is None


def test_store_rejects_expired_transactions() -> None:
    store = InMemoryAuthorizationStore()
    store.save(transaction(expires_at=time.time() - 1))

    assert store.consume("state") is None


def test_store_rejects_duplicate_state() -> None:
    store = InMemoryAuthorizationStore()
    store.save(transaction())

    with pytest.raises(InvalidCallbackError):
        store.save(transaction())


def test_transaction_redacts_code_verifier() -> None:
    assert "a" * 43 not in repr(transaction())
