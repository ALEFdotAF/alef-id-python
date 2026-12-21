import os

from alef_id import AlefIDClient, ClientConfig


def main() -> None:
    config = ClientConfig(
        issuer=os.environ["ALEF_ISSUER"],
        client_id=os.environ["ALEF_CLIENT_ID"],
        redirect_uri=os.environ["ALEF_REDIRECT_URI"],
        scopes=("openid", "profile", "email", "offline_access"),
    )
    with AlefIDClient(config) as client:
        authorization = client.create_authorization_url()
        print(f"Open this authorization URL in a browser: {authorization.url}")
        callback_url = input("Paste the complete callback URL: ").strip()
        tokens = client.exchange_code(callback_url)
        assert tokens.id_token_claims is not None
        userinfo = client.userinfo(
            tokens.access_token,
            expected_subject=tokens.id_token_claims.subject,
        )
        print(f"Authenticated subject: {userinfo.subject}")
        client.logout(
            refresh_token=tokens.refresh_token,
            access_token=tokens.access_token,
        )


if __name__ == "__main__":
    main()
