from __future__ import annotations

import pytest

from tests.helpers import CheckCode

POSITIVE = {
    "pickle_loads": """
        import pickle

        def restore(blob: bytes):
            return pickle.loads(blob)  # hit
    """,
    "yaml_load_without_loader": """
        import yaml

        def parse(text: str):
            return yaml.load(text)  # hit
    """,
    "yaml_load_full_loader": """
        import yaml

        def parse(text: str):
            return yaml.load(text, Loader=yaml.FullLoader)  # hit
    """,
    "eval_dynamic_and_aliased_dill": """
        import dill as serializer

        def run(expr: str, blob: bytes):
            value = eval(expr)  # hit
            return value, serializer.load(blob)  # hit
    """,
    "torch_load_default": """
        import torch

        def weights(path: str):
            return torch.load(path)  # hit
    """,
}

NEGATIVE = {
    "safe_yaml": """
        import yaml

        def parse(text: str):
            return yaml.safe_load(text), yaml.load(text, Loader=yaml.SafeLoader)
    """,
    "csafe_loader_positional": """
        from yaml import CSafeLoader, load

        def parse(text: str):
            return load(text, CSafeLoader)
    """,
    "literal_eval_and_json": """
        import ast
        import json

        def parse(text: str):
            return ast.literal_eval(text), json.loads(text)
    """,
    "eval_of_literal": """
        RESULT = eval("1 + 1")
    """,
    "torch_weights_only": """
        import torch

        def weights(path: str):
            return torch.load(path, weights_only=True)
    """,
}


@pytest.mark.parametrize("code", POSITIVE.values(), ids=POSITIVE.keys())
def test_flags_code_executing_deserializers(check: CheckCode, code: str) -> None:
    check(code, "ADG010")


@pytest.mark.parametrize("code", NEGATIVE.values(), ids=NEGATIVE.keys())
def test_ignores_safe_parsers(check: CheckCode, code: str) -> None:
    check(code, "ADG010")
