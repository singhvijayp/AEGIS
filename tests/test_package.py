"""Smoke test: the package can be imported."""

import aegis


def test_version() -> None:
    assert aegis.__version__ == "0.1.0"
