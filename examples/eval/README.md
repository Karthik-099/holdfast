# Holdfast Evaluate examples

| File | What |
|---|---|
| `acme-support.suite.yaml` | A suite: three scenarios (order status, a barge-in correction, a social engineer) x four built-in personas x three audio conditions, three repeats, seed 7. |
| `.github/workflows/holdfast-eval.yml` | A GitHub Actions workflow that runs the suite with the Holdfast action's `mode: eval` and fails the check under a 90% pass rate or on any Undecided conversation. Copy it to your agent's repository. |
| `mappings/acme-callcenter.yaml` | An ingest mapping (`vendor: custom`) that turns a fictional call-centre webhook into a Holdfast conversation, with the payload it reads in `acme-callcenter.payload.json`. |

```sh
holdfast eval list                                             # built-in suites and personas
holdfast eval run --suite acme-dental-booking --target demo --judge fake
holdfast eval run --suite examples/eval/acme-support.suite.yaml --target openai \
  --base-url https://agent.acme.example/v1 --model acme-support --judge fake \
  --repeats 3 --min-pass-rate 0.9 --fail-on-undecided --out head.json
holdfast eval compare base.json head.json
```

Docs: https://holdfast.karthikkpoojar.workers.dev/docs/voice-simulation/
