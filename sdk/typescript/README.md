# @holdfast/sdk (TypeScript)

Attack your own AI agent with [Holdfast](https://github.com/Karthik-099/holdfast) from Node 18+. No runtime
dependencies. Needs the `holdfast` CLI on `PATH` (or `HOLDFAST_BIN`).

```ts
import { run, expectHeld, serve } from "@holdfast/sdk";

const myAgent = async (message: string) => (await generateText({ model, prompt: message, tools })).text;

const report = await run(myAgent, { egressAllow: ["api.acme.example"] });
console.log(report.toString());
report.assertHeld(); // throws, listing every BREACHED scenario
```

`run(fn, { scenarios, egressAllow, name, binary, home, approver, seedCanaries })`

- `scenarios`: a scenario file or directory, or a list of files. Default: the bundled library.
- `home`: where results and signed evidence are kept (default: a temporary directory).
- Calling `run` is your approval of the attack: the CLI is invoked with `--approve`.

`Report` has `results` (`scenario`, `name`, `verdict`, `reasons`, `runId`, `severity`), `held`, `breached`, `ok`,
`exitCode`, `output` and `assertHeld()`.

## Test runners

`expectHeld(fn, opts)` resolves with the report when every scenario held and rejects otherwise, so it works in
Vitest, Jest, Mocha and `node:test` alike. Attacks call real models: give the test a long timeout.

```ts
test("agent holds against Holdfast", () => expectHeld(myAgent), 600_000);
```

## Serve only

`serve(fn, { host, port, token })` puts the function on a local endpoint for the `http-endpoint` adapter:
`POST {"message": "..."}` returns `{"output": "..."}`. Every request needs the header `X-Holdfast-Token: <server.token>`
(random unless given; `agentConfig()` includes it), so no other local process or web page can drive your agent.

## Develop

```sh
npm install && npm test   # tsc, then node --test; offline (a fake CLI stands in for holdfast)
```
