"""Holdfast Python SDK: put any agent callable in front of Holdfast's attack scenarios.

    import holdfast

    def my_agent(message: str) -> str: ...

    report = holdfast.run(my_agent)
    report.assert_held()
"""

from ._serve import Server, serve
from ._run import HoldfastError, Report, Result, run

__all__ = ["serve", "run", "Server", "Report", "Result", "HoldfastError"]
__version__ = "0.1.0"
