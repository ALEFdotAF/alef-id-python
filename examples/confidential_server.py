import os

from alef_id import AlefIDClient, ClientConfig


def build_client() -> AlefIDClient:
    return AlefIDClient(
        ClientConfig(
            issuer=os.environ["ALEF_ISSUER"],
            client_id=os.environ["ALEF_CLIENT_ID"],
            redirect_uri=os.environ["ALEF_REDIRECT_URI"],
            client_secret=os.environ["ALEF_CLIENT_SECRET"],
        )
    )


# Integrate these calls with the framework's server-side session and CSRF-safe
# callback route. Never add tokens to templates, URLs, logs, or browser storage.
def main() -> None:
    with build_client() as client:
        authorization = client.create_authorization_url()
        print(f"Authorization URL: {authorization.url}")
        callback_url = input("Complete callback URL: ").strip()
        tokens = client.exchange_code(callback_url)
        assert tokens.id_token_claims is not None
        print(f"Authenticated subject: {tokens.id_token_claims.subject}")


if __name__ == "__main__":
    main()
