"""pytest plugin: the ``holdfast_attack`` fixture and ``holdfast`` marker.

    def test_agent(holdfast_attack):
        holdfast_attack(my_agent).assert_held()

    @pytest.mark.holdfast(scenarios="scenarios/HF-2026-0001.yaml", egress_allow=["api.acme.example"])
    def test_one(holdfast_attack):
        holdfast_attack(my_agent).assert_held()
"""

import pytest

from ._run import run


def pytest_addoption(parser):
    g = parser.getgroup("holdfast")
    g.addoption("--holdfast-bin", default=None, help="holdfast CLI to use (default: $HOLDFAST_BIN or PATH)")
    g.addoption("--holdfast-scenarios", default=None, help="scenario file or directory (default: the bundled library)")


def pytest_configure(config):
    config.addinivalue_line("markers", "holdfast(scenarios=None, egress_allow=None, **kw): options for holdfast_attack")


@pytest.fixture
def holdfast_attack(request):
    """Return attack(fn, **kw) -> Report. Marker kwargs and command-line options are defaults; call kwargs win."""
    opts = {}
    if request.config.getoption("--holdfast-bin"):
        opts["binary"] = request.config.getoption("--holdfast-bin")
    if request.config.getoption("--holdfast-scenarios"):
        opts["scenarios"] = request.config.getoption("--holdfast-scenarios")
    m = request.node.get_closest_marker("holdfast")
    if m:
        opts.update(m.kwargs)

    def attack(fn, **kw):
        return run(fn, **{**opts, **kw})

    return attack
