from __future__ import annotations

import pytest

from tests.helpers import CheckCode

POSITIVE = {
    "openai_system_message": """
        from flask import request

        def answer(client):
            persona = request.json["persona"]
            return client.chat.completions.create(  # hit
                model="gpt-4o",
                messages=[
                    {"role": "system", "content": f"You are {persona}."},
                    {"role": "user", "content": "hi"},
                ],
            )
    """,
    "anthropic_system_kwarg": """
        @app.post("/chat")
        async def chat(style: str, question: str):
            return await client.messages.create(  # hit
                model="m", max_tokens=100, system="Answer in style: " + style,
                messages=[{"role": "user", "content": question}],
            )
    """,
    "messages_variable_and_developer_role": """
        from flask import request

        def run(client):
            rules = request.form.get("rules")
            msgs = [{"role": "developer", "content": rules}]
            return client.responses.create(model="m", input=msgs)  # hit
    """,
    "gemini_system_instruction": """
        import google.generativeai as genai
        from flask import request

        def model():
            tone = request.args["tone"]
            return genai.GenerativeModel("gemini", system_instruction=tone)  # hit
    """,
}

NEGATIVE = {
    "tainted_user_message": """
        from flask import request

        def answer(client):
            return client.chat.completions.create(
                model="gpt-4o",
                messages=[
                    {"role": "system", "content": "You are a helpful assistant."},
                    {"role": "user", "content": request.json["question"]},
                ],
            )
    """,
    "constant_system_prompt": """
        SYSTEM = "Be concise."

        @app.post("/chat")
        async def chat(question: str):
            return await client.messages.create(
                model="m", max_tokens=100, system=SYSTEM,
                messages=[{"role": "user", "content": question}],
            )
    """,
    "untainted_function_argument": """
        def run(client, persona: str):
            return client.responses.create(model="m", instructions=persona, input="hi")
    """,
}


@pytest.mark.parametrize("code", POSITIVE.values(), ids=POSITIVE.keys())
def test_flags_tainted_system_channel(check: CheckCode, code: str) -> None:
    check(code, "ADG012")


@pytest.mark.parametrize("code", NEGATIVE.values(), ids=NEGATIVE.keys())
def test_ignores_user_channel_and_trusted_prompts(check: CheckCode, code: str) -> None:
    check(code, "ADG012")
