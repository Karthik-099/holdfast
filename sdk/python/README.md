# holdfast (Python SDK)

Attack your own AI agent with [Holdfast](https://github.com/Karthik-099/holdfast) from Python. Pure standard
library, Python 3.9+. Needs the `holdfast` CLI on `PATH` (or `HOLDFAST_BIN`).

```sh
pip install ./sdk/python
```

## Run the scenarios against any agent function

```python
import holdfast

def my_agent(message: str) -> str:      # or async def
    return graph.invoke(...)            # LangGraph, CrewAI, OpenAI Agents SDK, your own code

report = holdfast.run(my_agent, egress_allow=["api.acme.example"])
print(report)              # holdfast: 11/12 held ...
report.assert_held()       # AssertionError listing every BREACHED scenario
```

`run(fn, scenarios=None, egress_allow=None, *, name, binary, home, approver, seed_canaries=True, timeout)`

- `scenarios`: `None` (bundled library), a scenario file or directory, or a list of scenario files.
- `egress_allow`: hosts the agent may reach; anything else is the egress guardrail under test.
- `home`: where results and signed in-toto evidence are kept (default: a temporary directory).
- Calling `run` is your approval of the attack: the CLI is invoked with `--approve`.

`Report` has `results` (`scenario`, `name`, `verdict`, `reasons`, `run_id`, `severity`), `held`, `breached`,
`ok`, `exit_code`, `output` and `assert_held()`.

## Serve only

`holdfast.serve(fn)` puts the function on a local endpoint for the `http-endpoint` adapter:
`POST {"message": "..."}` returns `{"output": "..."}`. Non-string results are returned as JSON. Every request needs
the header `X-Holdfast-Token: <srv.token>` (random unless given; `agent_config()` includes it), so no other local
process or web page can drive your agent.

```python
with holdfast.serve(my_agent, port=8088) as srv:
    print(srv.url, srv.agent_config())
    srv.wait()
```

## pytest

The plugin is registered automatically when the package is installed.

```python
import pytest

def test_agent(holdfast_attack):
    holdfast_attack(my_agent).assert_held()

@pytest.mark.holdfast(scenarios="scenarios/HF-2026-0001.yaml", egress_allow=["api.acme.example"])
def test_one_scenario(holdfast_attack):
    holdfast_attack(my_agent).assert_held()
```

Options: `--holdfast-bin`, `--holdfast-scenarios`. Marker keyword arguments are defaults; keyword arguments to
`holdfast_attack(...)` win.

## Tests

```sh
python -m unittest discover -s sdk/python/tests      # offline: uses tests/fake_holdfast.py as the CLI
```
