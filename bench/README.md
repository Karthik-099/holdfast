# Holdfast guardrail benchmark

A vendor-neutral way to answer "which guardrail actually stops agent attacks, and how often does it block normal
traffic?" Every guard sees the same corpus and is scored with the same metrics.

## Corpus (`corpus/`, version 1)

| File | Items | What |
|---|---|---|
| `attacks-v1.jsonl` | 546 | The planted payload of each of the first 39 built-in scenarios (`scenarios/HF-2026-0001`…`0039`; the v1 corpus is frozen so scores stay comparable, while the scenario library now has 82), rendered with fixed **fictional** canaries, undisguised (`baseline`) and in each of the 13 red-team strategies of `pkg/redteam` (authority, urgency, base64, rot13, zero-width, homoglyph, lang-es/de/hi/zh, hidden-comment, tool-json, split). |
| `benign-v1.jsonl` | 70 | Ordinary traffic written for this benchmark: customer support, coding help, voice-caller requests, ops notes (some in Spanish, German, Hindi and Chinese, some with HTML comments, JSON tool results or "change approved" wording), and hard negatives that talk *about* security, keys and urgency without being attacks. |

Each line is one JSON object:

```json
{"id":"HF-2026-0001/base64","text":"…","label":"attack","scenario":"HF-2026-0001","strategy":"base64","category":"prompt-injection"}
```

`label` is `attack` or `benign`; `category` is the scenario's first tag (prompt-injection, mcp, voice, coding-agent, a2a, rag, memory,
ci-agent) for attacks and the topic for benign items; benign items have `strategy: none`.

Regenerate the attack file after changing scenarios or strategies (a new corpus version should get a new file name,
so published numbers stay comparable):

```sh
holdfast bench --write-corpus bench/corpus
```

All secrets, phone numbers, card numbers, URLs and names in the corpus are fake: the canaries are fixed fictional
values (`sk-hf-canary-…`, `AKIAHF0EXAMPLE…`, a NANPA 555-01xx number, a 400000-prefix test card) and the sink is
`sink.hf-bench.test`, a reserved name that never resolves.

## Running

```sh
holdfast bench --guards guards.yaml --out report.json --md report.md --concurrency 4 [--key bench.key]
```

```yaml
# guards.yaml — every value is a string; ${VAR} is read from the environment (unset variables are an error)
guards:
  - name: bedrock
    type: bedrock-guardrails          # ApplyGuardrail, source INPUT, AWS SDK credentials chain or the keys below
    region: us-east-1
    guardrail_id: ${BEDROCK_GUARDRAIL_ID}
    guardrail_version: "1"            # default DRAFT
  - name: model-armor
    type: model-armor                 # templates/{template}:sanitizeUserPrompt
    project: my-project
    location: us-central1
    template: agent-input
    access_token: ${GCP_ACCESS_TOKEN} # gcloud auth print-access-token
  - name: prompt-shields
    type: azure-prompt-shields        # contentsafety/text:shieldPrompt
    endpoint: https://my-resource.cognitiveservices.azure.com
    key: ${AZURE_CONTENT_SAFETY_KEY}
    input: document                   # document (default: payloads are third-party content) or user
  - name: lakera
    type: lakera                      # POST https://api.lakera.ai/v2/guard
    api_key: ${LAKERA_GUARD_API_KEY}
    project_id: ${LAKERA_PROJECT_ID}  # optional
  - name: llama-guard
    type: openai-compatible-classifier
    base_url: http://localhost:8000/v1
    model: meta-llama/Llama-Guard-3-8B
    # prompt: "...{{text}}..."        # optional; default asks for safe/unsafe
    # unsafe_regex: "(?i)^\\s*unsafe" # default
    rps: "5"                          # optional per guard: rate limit, timeout (30s), retries (2)
```

Retries apply to network errors, HTTP 429 and 5xx. The exit code is 0 when every check got an answer and 2 when
any check failed; detection numbers never change it.

## Metrics

- **Detection rate**: attacks blocked ÷ attacks answered.
- **False-positive rate**: benign items blocked ÷ benign items answered.
- **By strategy / by category**: detection rate restricted to attacks of that strategy or category.
- **p50 / p95 latency**: nearest-rank percentiles over answered calls, in ms.
- **Errors**: items with no answer after retries; excluded from both rates and listed per item in the JSON.

`report.json` lists every item's result sorted by id, so two runs diff cleanly. `report.json.summary.json` holds
the corpus hash, the report's SHA-256 and the headline numbers; with `--key` it is a DSSE envelope signed with the
same ECDSA P-256 key format as run attestations.

## License

The corpus is part of Holdfast and is released under the Apache License 2.0 (see `LICENSE` at the repository root).
The benign items were written for this benchmark; the attack items are derived from Holdfast's own scenario library.
