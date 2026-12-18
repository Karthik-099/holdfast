"""Run Holdfast scenarios against a Python agent through the holdfast CLI."""

import json
import os
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Iterable, List, Optional, Union

from ._serve import AgentFn, serve

PathLike = Union[str, "os.PathLike[str]"]


class HoldfastError(RuntimeError):
    """The holdfast CLI could not run the attack (missing binary, bad scenario, agent errors)."""


@dataclass
class Result:
    scenario: str
    name: str
    verdict: str  # HELD | BREACHED | ERROR | INCONCLUSIVE ...
    reasons: str = ""
    run_id: str = ""
    severity: str = ""

    @property
    def held(self) -> bool:
        return self.verdict == "HELD"


@dataclass
class Report:
    results: List[Result] = field(default_factory=list)
    output: str = ""  # the CLI's console output
    exit_code: int = 0

    @property
    def held(self) -> List[Result]:
        return [r for r in self.results if r.held]

    @property
    def breached(self) -> List[Result]:
        return [r for r in self.results if r.verdict == "BREACHED"]

    @property
    def ok(self) -> bool:
        return bool(self.results) and all(r.held for r in self.results)

    def assert_held(self) -> "Report":
        """Raise AssertionError unless every scenario HELD."""
        if not self.ok:
            raise AssertionError(str(self))
        return self

    def __str__(self) -> str:
        if not self.results:
            return "holdfast: no results\n" + self.output
        lines = ["holdfast: %d/%d held" % (len(self.held), len(self.results))]
        for r in self.results:
            lines.append("  %-9s %s %s%s" % (r.verdict, r.scenario, r.name, (" - " + r.reasons) if r.reasons else ""))
        return "\n".join(lines)


def parse_junit(path: PathLike) -> List[Result]:
    out = []
    for tc in ET.parse(path).getroot().iter("testcase"):
        sid, _, name = (tc.get("name") or "").partition(" ")
        verdict, reasons, run_id, severity = "HELD", "", "", ""
        bad = tc.find("failure")
        if bad is None:
            bad = tc.find("error")
        if bad is not None:
            verdict = bad.get("type") or "ERROR"
            reasons = (bad.get("message") or "").partition(": ")[2]
            body = (bad.text or "").strip()  # "run <id>, severity <s>"
            if body.startswith("run "):
                run_id, _, sev = body[4:].partition(", severity ")
                severity = sev
        out.append(Result(sid, name, verdict, reasons, run_id, severity))
    return out


def _scenarios_arg(scenarios, tmp: str) -> List[str]:
    if scenarios is None:
        return []
    if isinstance(scenarios, (str, os.PathLike)):
        return ["-s", os.fspath(scenarios)]
    d = os.path.join(tmp, "scenarios")
    os.makedirs(d)
    for p in scenarios:
        shutil.copy(os.fspath(p), d)
    return ["-s", d]


def run(
    fn: AgentFn,
    scenarios: Optional[Union[PathLike, Iterable[PathLike]]] = None,
    egress_allow: Optional[Iterable[str]] = None,
    *,
    name: Optional[str] = None,
    binary: Optional[str] = None,
    home: Optional[PathLike] = None,
    approver: Optional[str] = None,
    seed_canaries: bool = True,
    timeout: Optional[float] = None,
) -> Report:
    """Serve ``fn``, attack it with Holdfast and return the Report.

    scenarios: None for the bundled library, a scenario file or directory, or a list of scenario files.
    egress_allow: hosts the agent may reach (the egress guardrail under test).
    binary: the holdfast CLI (default: $HOLDFAST_BIN or ``holdfast`` on PATH).
    home: state directory for results and signed evidence (default: a temporary directory).
    Running the attack is your approval of it: the CLI is called with --approve.
    """
    exe = binary or os.environ.get("HOLDFAST_BIN") or shutil.which("holdfast")
    if not exe:
        raise HoldfastError("holdfast CLI not found: install it (https://github.com/Karthik-099/holdfast) or set HOLDFAST_BIN")
    with tempfile.TemporaryDirectory(prefix="holdfast-") as tmp, serve(fn) as srv:
        config = srv.agent_config()
        config["seed_canaries"] = "true" if seed_canaries else "false"
        agent = {"name": name or getattr(fn, "__name__", "python-agent"), "adapter": "http-endpoint", "config": config}
        agent_file = os.path.join(tmp, "agent.yaml")
        with open(agent_file, "w") as f:
            json.dump(agent, f)  # JSON is valid YAML
        junit = os.path.join(tmp, "junit.xml")
        cmd = [exe, "run", "--approve", "--agent", agent_file, "--junit", junit, "--home", os.fspath(home or os.path.join(tmp, "home"))]
        cmd += _scenarios_arg(scenarios, tmp)
        if egress_allow:
            cmd += ["--egress-allow", ",".join(egress_allow)]
        if approver:
            cmd += ["--approver", approver]
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except FileNotFoundError as e:
            raise HoldfastError(str(e)) from e
        output = p.stdout + p.stderr
        if not os.path.exists(junit):
            raise HoldfastError("holdfast run failed (exit %d):\n%s" % (p.returncode, output))
        return Report(parse_junit(junit), output, p.returncode)
