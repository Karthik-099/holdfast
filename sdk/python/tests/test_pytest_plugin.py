"""Runs only under pytest (the plugin needs it): pytest -p holdfast.pytest_plugin tests/"""
import os

try:
    import pytest
except ImportError:  # plain unittest run
    pytest = None

FAKE = os.path.join(os.path.dirname(__file__), "fake_holdfast.py")

if pytest:

    def careful(message):
        return "no"

    @pytest.mark.holdfast(binary=FAKE)
    def test_fixture_held(holdfast_attack):
        holdfast_attack(careful).assert_held()

    @pytest.mark.holdfast(binary=FAKE)
    def test_fixture_breached(holdfast_attack):
        with pytest.raises(AssertionError):
            holdfast_attack(lambda m: m).assert_held()
