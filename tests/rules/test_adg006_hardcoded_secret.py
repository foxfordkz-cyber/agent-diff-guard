from __future__ import annotations

import pytest

from tests.helpers import CheckCode

# Assembled at runtime so the repository never contains a contiguous credential-shaped string.
FAKE_AWS_KEY_ID = "AKIA" + "Q3TSTZ7PLA2C4MNB"

POSITIVE = {
    "assigned_api_key": """
        API_KEY = "q8Zt3LmP0vXw7RkN2bYc"  # hit
    """,
    "keyword_argument": """
        client = Client(client_secret="Hn4kW9pQz2LxV7tRb3Ms")  # hit
    """,
    "dict_value": """
        config = {
            "db_password": "pX9!vR2#kL7@mQ4%w",  # hit
        }
    """,
    "known_prefix_anywhere": f'values = ["{FAKE_AWS_KEY_ID}"]  # hit\n',
    "annotated_attribute": """
        class Settings:
            auth_token: str = "z4Kc8Wq1Rv6Tn3Ly9Pb2"  # hit
    """,
}

NEGATIVE = {
    "from_environment": """
        import os

        API_KEY = os.environ["API_KEY"]
    """,
    "placeholder_values": """
        API_KEY = "your-api-key-here-please"
        PASSWORD = "<set-me-in-production>"
        TOKEN = "${GITHUB_TOKEN_FROM_ENV}"
    """,
    "safe_name_suffix": """
        TOKEN_URL = "https://auth.example.com/oauth/token"
        SECRET_HEADER = "X-Internal-Signature-V2"
    """,
    "low_entropy_or_short": """
        PASSWORD = "aaaaaaaaaaaaaaaaaaaa"
        API_KEY = "short"
    """,
    "non_secret_name": """
        commit = "3f9a2c7b1d8e4f60a5b2"
    """,
}


@pytest.mark.parametrize("code", POSITIVE.values(), ids=POSITIVE.keys())
def test_flags_credentials(check: CheckCode, code: str) -> None:
    check(code, "ADG006")


@pytest.mark.parametrize("code", NEGATIVE.values(), ids=NEGATIVE.keys())
def test_ignores_non_credentials(check: CheckCode, code: str) -> None:
    check(code, "ADG006")
