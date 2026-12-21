import base64
import hashlib
import re
import secrets
from dataclasses import dataclass, field

_VERIFIER = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")


@dataclass(frozen=True)
class PKCEPair:
    verifier: str = field(repr=False)
    challenge: str
    method: str = "S256"


def code_challenge_s256(verifier: str) -> str:
    if not _VERIFIER.fullmatch(verifier):
        raise ValueError("PKCE verifier must contain 43 to 128 unreserved characters")
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def generate_pkce() -> PKCEPair:
    verifier = secrets.token_urlsafe(64)
    return PKCEPair(verifier=verifier, challenge=code_challenge_s256(verifier))
