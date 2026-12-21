class AlefIDError(Exception):
    """Base error for the ALEF ID SDK."""


class ConfigurationError(AlefIDError):
    """The client configuration or provider metadata is unsafe or invalid."""


class TransportError(AlefIDError):
    """An HTTP operation failed without exposing request credentials."""


class InvalidCallbackError(AlefIDError):
    """The authorization response is invalid, expired, or already consumed."""


class TokenValidationError(AlefIDError):
    """An ID token or UserInfo response failed validation."""


class OAuthError(AlefIDError):
    """The provider returned a protocol error."""

    def __init__(self, error: str, *, status_code: int | None = None) -> None:
        super().__init__(f"ALEF ID authorization failed: {error}")
        self.error = error
        self.status_code = status_code
