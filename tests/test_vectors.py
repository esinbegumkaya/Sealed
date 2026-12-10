"""tests/vectors/vectors.json is regenerated deterministically and matches the implementation."""

import json
from pathlib import Path

from tests.vectors.generate import build

VECTORS = Path(__file__).with_name("vectors") / "vectors.json"


def test_vectors_are_up_to_date():
    assert json.loads(VECTORS.read_text("utf-8")) == build()
