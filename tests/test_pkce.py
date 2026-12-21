import re

from alef_id import code_challenge_s256, generate_pkce


def test_rfc7636_s256_vector() -> None:
    verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

    assert code_challenge_s256(verifier) == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"


def test_generated_verifiers_are_unique_and_valid() -> None:
    first = generate_pkce()
    second = generate_pkce()

    assert 43 <= len(first.verifier) <= 128
    assert re.fullmatch(r"[A-Za-z0-9\-._~]+", first.verifier)
    assert first.method == "S256"
    assert first.challenge == code_challenge_s256(first.verifier)
    assert first.verifier != second.verifier
    assert "test-only" not in repr(first)
