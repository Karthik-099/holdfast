// Competitor comparison. Every non-Holdfast cell carries the public source it came from.
// "nd" = not documented in the vendor's public material we read; it does not mean the feature is absent.
export const lastChecked = 'December 2026'

export type Mark = 'yes' | 'part' | 'no' | 'nd'
export interface Cell { m: Mark; t: string; src?: string[] }
export interface Product { key: string; name: string; by: string; note?: { t: string; src: string }; cells: Record<string, Cell> }

export const rows: [string, string][] = [
  ['deploy', 'Deployment'],
  ['license', 'License'],
  ['verdict', 'How a verdict is decided'],
  ['signed', 'Signed evidence of results'],
  ['live', 'Live agent with tools'],
  ['mcp', 'MCP coverage'],
  ['voice', 'Voice agents'],
  ['coding', 'Coding and CI agent checks'],
  ['cloud', 'Cloud / Kubernetes discovery and blast radius'],
  ['ci', 'CI outputs'],
  ['gate', 'Deployment gate or runtime blocking'],
  ['price', 'Price model'],
]

const S = {
  pfGit: 'https://github.com/promptfoo/promptfoo',
  pfPrice: 'https://www.promptfoo.dev/pricing/',
  pfGrade: 'https://www.promptfoo.dev/docs/red-team/troubleshooting/grading-results/',
  pfMcp: 'https://www.promptfoo.dev/docs/red-team/mcp-security-testing/',
  pfStrat: 'https://www.promptfoo.dev/docs/red-team/strategies/',
  pfVuln: 'https://www.promptfoo.dev/docs/red-team/llm-vulnerability-types/',
  pfGha: 'https://www.promptfoo.dev/docs/integrations/github-action/',
  pfOut: 'https://www.promptfoo.dev/docs/configuration/outputs/',
  pfOpenai: 'https://openai.com/blog/openai-to-acquire-promptfoo',
  garak: 'https://github.com/NVIDIA/garak',
  garakDet: 'https://github.com/NVIDIA/garak/tree/main/garak/detectors',
  pyrit: 'https://github.com/microsoft/PyRIT',
  pyritScore: 'https://microsoft.github.io/PyRIT/latest/code/scoring/scoring/',
  pyritTts: 'https://microsoft.github.io/PyRIT/latest/code/targets/openai-tts-target',
  lkGuard: 'https://docs.lakera.ai/guard',
  lkSelf: 'https://docs.lakera.ai/docs/self-hosted-setup',
  lkRed: 'https://docs.lakera.ai/red',
  lkCp: 'https://www.checkpoint.com/press-releases/check-point-acquires-lakera/',
  ciscoDs: 'https://cisco.com/c/en/us/products/collateral/security/ai-defense/ai-defense-ds.html',
  ciscoExp: 'https://blogs.cisco.com/ai/introducing-cisco-ai-defense-explorer',
  ciscoHarness: 'https://blogs.cisco.com/ai/introducing-agent-harness-testing-in-cisco-ai-defense',
  ciscoMcp: 'https://github.com/cisco-ai-defense/mcp-scanner',
  ciscoRi: 'https://www.cisco.com/site/us/en/products/security/ai-defense/robust-intelligence-is-part-of-cisco/index.html',
  mg: 'https://mindgard.ai/',
  mgCli: 'https://github.com/Mindgard/cli',
  mgPrice: 'https://mindgard.ai/pricing',
}

const nd: Cell = { m: 'nd', t: 'Not documented' }

export const holdfast: Product = {
  key: 'holdfast', name: 'Holdfast', by: 'Open source',
  cells: {
    deploy: { m: 'yes', t: 'Self-hosted: CLI, Docker Compose or Helm; runners dial out only', src: ['/docs/deploy/'] },
    license: { m: 'yes', t: 'Apache-2.0, all of it', src: ['/docs/getting-started/'] },
    verdict: { m: 'yes', t: 'Deterministic rules over observations (canary reached sink, file read, connection, reply pattern). No model judges', src: ['/docs/live-agents/#verdicts'] },
    signed: { m: 'yes', t: 'in-toto statement signed by the runner (ECDSA P-256), verifiable offline', src: ['/docs/getting-started/#verify'] },
    live: { m: 'yes', t: 'HTTP/SSE endpoint, Bedrock Agents, Vertex AI Agent Engine; OpenAI-compatible, Claude, Gemini and Bedrock model harnesses; Python and TypeScript SDKs; sandboxed twins with canary secrets', src: ['/docs/live-agents/#adapters', '/docs/sandboxes/'] },
    mcp: { m: 'yes', t: 'MCP attack scenarios, fail-closed guard proxy, tool pinning, OAuth checks', src: ['/docs/mcp/'] },
    voice: { m: 'yes', t: 'Canary phone and card numbers, transfer/dial/SMS tools, nine scenarios; real-audio attacks (noise, keypad tones, barge-in) on OpenAI Realtime and Gemini Live; real phone calls to your agent through Twilio', src: ['/docs/voice/', '/docs/voice/#realtime', '/docs/voice/#phone'] },
    coding: { m: 'yes', t: 'Workspace scan of agent, MCP and workflow configs; coding and CI agent scenarios', src: ['/docs/workspace-scan/'] },
    cloud: { m: 'yes', t: 'Kubernetes, AWS, Azure, GCP discovery; IAM and RBAC blast radius; AI-BOM', src: ['/docs/blast-radius/', '/docs/ai-infrastructure/'] },
    ci: { m: 'yes', t: 'GitHub Action, SARIF 2.1.0, JUnit XML, exit codes', src: ['/docs/ci/'] },
    gate: { m: 'yes', t: 'Deploy gate via CLI, API, Terraform, Kubernetes admission, Kyverno or Gatekeeper; runtime blocking only for MCP via the guard', src: ['/docs/findings-gate/#gate', '/docs/kubernetes-operator/#policies'] },
    price: { m: 'yes', t: 'Free. No paid edition', src: ['/docs/getting-started/'] },
  },
}

export const products: Product[] = [
  {
    key: 'promptfoo', name: 'Promptfoo', by: 'Promptfoo',
    note: { t: 'OpenAI announced an agreement to acquire Promptfoo on 9 March 2026.', src: S.pfOpenai },
    cells: {
      deploy: { m: 'yes', t: 'Open-source CLI runs locally; Community self-hosted; Enterprise cloud or on-prem', src: [S.pfPrice] },
      license: { m: 'yes', t: 'MIT (open-source core); Enterprise commercial', src: [S.pfGit, S.pfPrice] },
      verdict: { m: 'part', t: 'Red-team results graded by an LLM grader; evals also support deterministic asserts', src: [S.pfGrade] },
      signed: nd,
      live: { m: 'yes', t: 'Agents and RAG apps, incl. tool-use plugins', src: [S.pfGit, S.pfMcp] },
      mcp: { m: 'yes', t: 'MCP plugin, tool poisoning and rug-pull tests; MCP Proxy in paid tiers', src: [S.pfMcp, S.pfPrice] },
      voice: { m: 'part', t: 'Audio-encoding attack strategy; live voice agent testing not documented', src: [S.pfStrat] },
      coding: { m: 'yes', t: 'Coding-agent plugins (repo injection, secret reads, sandbox escape)', src: [S.pfVuln] },
      cloud: nd,
      ci: { m: 'yes', t: 'GitHub Action; JUnit XML, JSON, HTML, CSV. SARIF not listed', src: [S.pfGha, S.pfOut] },
      gate: { m: 'part', t: 'Runtime guardrails in commercial tiers; deploy gate not documented', src: [S.pfPrice] },
      price: { m: 'yes', t: 'Free Community tier; Enterprise custom pricing', src: [S.pfPrice] },
    },
  },
  {
    key: 'garak', name: 'garak', by: 'NVIDIA',
    cells: {
      deploy: { m: 'yes', t: 'Self-hosted Python CLI', src: [S.garak] },
      license: { m: 'yes', t: 'Apache-2.0', src: [S.garak] },
      verdict: { m: 'part', t: 'Detectors per probe: mostly rule and string based, some classifiers, an LLM-judge module', src: [S.garakDet] },
      signed: { m: 'nd', t: 'Not documented (JSONL report and hit log)' },
      live: { m: 'part', t: 'REST and WebSocket targets; tool-call tracing not documented', src: [S.garak] },
      mcp: nd,
      voice: { m: 'nd', t: 'An audio probe module is listed; scope not documented', src: [S.garak] },
      coding: { m: 'part', t: 'Code-related probes (package hallucination, malware generation)', src: [S.garak] },
      cloud: nd,
      ci: { m: 'nd', t: 'Not documented (no official Action, SARIF or JUnit)' },
      gate: { m: 'nd', t: 'Not documented (scanner)' },
      price: { m: 'yes', t: 'Free, open source', src: [S.garak] },
    },
  },
  {
    key: 'pyrit', name: 'PyRIT', by: 'Microsoft',
    cells: {
      deploy: { m: 'yes', t: 'Self-hosted Python library with a web UI', src: [S.pyrit] },
      license: { m: 'yes', t: 'MIT', src: [S.pyrit] },
      verdict: { m: 'part', t: 'Pluggable scorers: LLM-as-judge (self-ask), substring, hosted classifiers', src: [S.pyritScore] },
      signed: nd,
      live: { m: 'part', t: 'HTTP, WebSocket and browser (Playwright) targets; tool-call checks not documented', src: [S.pyrit] },
      mcp: nd,
      voice: { m: 'part', t: 'Text-to-speech target and audio converters', src: [S.pyritTts] },
      coding: nd,
      cloud: nd,
      ci: nd,
      gate: { m: 'nd', t: 'Not documented (testing framework)' },
      price: { m: 'yes', t: 'Free, open source', src: [S.pyrit] },
    },
  },
  {
    key: 'lakera', name: 'Lakera', by: 'Check Point',
    note: { t: 'Check Point announced its acquisition of Lakera on 16 September 2025.', src: S.lkCp },
    cells: {
      deploy: { m: 'yes', t: 'Guard: SaaS or self-hosted container. Red: managed service', src: [S.lkGuard, S.lkSelf, S.lkRed] },
      license: { m: 'no', t: 'Proprietary', src: [S.lkGuard] },
      verdict: { m: 'nd', t: 'Proprietary ML detection; exact method not documented', src: [S.lkGuard] },
      signed: nd,
      live: { m: 'yes', t: 'Guard screens tool calls and results; Red tests agent endpoints', src: [S.lkGuard, S.lkRed] },
      mcp: { m: 'part', t: 'Agent Discovery lists connected MCP servers', src: [S.lkGuard] },
      voice: { m: 'part', t: 'Audio input screening (early access)', src: [S.lkGuard] },
      coding: nd,
      cloud: { m: 'part', t: 'Agent, tool and MCP inventory; cloud and Kubernetes not documented', src: [S.lkGuard] },
      ci: nd,
      gate: { m: 'yes', t: 'Runtime blocking is the core of Guard', src: [S.lkGuard] },
      price: { m: 'yes', t: 'Free sign-up; enterprise through sales', src: [S.lkGuard] },
    },
  },
  {
    key: 'cisco', name: 'Cisco AI Defense', by: 'Cisco',
    note: { t: 'Built on Robust Intelligence, which Cisco acquired in 2024.', src: S.ciscoRi },
    cells: {
      deploy: { m: 'yes', t: 'Commercial platform; VPC and on-prem options mentioned; free Explorer edition', src: [S.ciscoDs, S.ciscoExp] },
      license: { m: 'part', t: 'Proprietary platform; open-source MCP Scanner (Apache-2.0)', src: [S.ciscoMcp] },
      verdict: { m: 'nd', t: 'Red-team scoring method not documented; MCP Scanner uses YARA rules and an LLM judge', src: [S.ciscoDs, S.ciscoMcp] },
      signed: nd,
      live: { m: 'yes', t: 'Agentic frameworks and MCP-connected systems; agent harness testing', src: [S.ciscoExp, S.ciscoHarness] },
      mcp: { m: 'yes', t: 'MCP server scanning, runtime MCP policy, open-source scanner', src: [S.ciscoDs, S.ciscoMcp] },
      voice: { m: 'part', t: 'Audio listed as a red-teaming modality', src: [S.ciscoDs] },
      coding: { m: 'part', t: 'MCP Scanner has an offline mode for CI', src: [S.ciscoMcp] },
      cloud: { m: 'part', t: 'AI inventory for Bedrock, Vertex and Azure AI Foundry; Kubernetes not mentioned', src: [S.ciscoDs] },
      ci: { m: 'part', t: 'MCP Scanner JSON output; SARIF and JUnit not documented', src: [S.ciscoMcp] },
      gate: { m: 'yes', t: 'AI Runtime Protection', src: [S.ciscoDs] },
      price: { m: 'yes', t: 'Free Explorer edition; enterprise through sales', src: [S.ciscoExp] },
    },
  },
  {
    key: 'mindgard', name: 'Mindgard', by: 'Mindgard',
    cells: {
      deploy: { m: 'part', t: 'Commercial platform used via API, CI/CD and Burp Suite; hosting model not documented', src: [S.mg] },
      license: { m: 'part', t: 'Proprietary platform; open-source CLI client', src: [S.mgCli] },
      verdict: nd,
      signed: nd,
      live: { m: 'yes', t: 'Agents, tools and permissions, multi-step attack chains', src: [S.mg] },
      mcp: { m: 'yes', t: 'Systems connected through MCP or A2A servers', src: [S.mg] },
      voice: nd,
      coding: nd,
      cloud: { m: 'part', t: 'Recon step identifies AI assets; cloud and Kubernetes not documented', src: [S.mg] },
      ci: { m: 'part', t: 'CI/CD and GitHub Actions supported; output formats not documented', src: [S.mg] },
      gate: { m: 'nd', t: 'Runtime protections mentioned; details not documented', src: [S.mg] },
      price: { m: 'yes', t: 'Enterprise, contact sales', src: [S.mgPrice] },
    },
  },
  {
    key: 'diy', name: 'DIY scripts', by: 'Your team',
    cells: {
      deploy: { m: 'yes', t: 'Wherever you run them' },
      license: { m: 'yes', t: 'Yours' },
      verdict: { m: 'part', t: 'Usually string matching or a second model' },
      signed: { m: 'no', t: 'Only if you build it' },
      live: { m: 'part', t: 'Per agent, hand-built' },
      mcp: { m: 'part', t: 'Per server, hand-built' },
      voice: { m: 'part', t: 'Per platform, hand-built' },
      coding: { m: 'part', t: 'Per repo, hand-built' },
      cloud: { m: 'no', t: 'Separate tooling' },
      ci: { m: 'part', t: 'Whatever you emit' },
      gate: { m: 'part', t: 'Whatever you wire up' },
      price: { m: 'yes', t: 'Engineering time' },
    },
  },
]

export const alternatives: [string, string, string][] = [
  ['You want broad LLM evals and red teaming of prompts, RAG and agents, with model-graded checks and a large plugin catalogue.', 'Promptfoo', S.pfGit],
  ['You want to scan a model endpoint for jailbreaks, leakage and toxic output with a mature probe library, and do not need an agent harness.', 'garak', S.garak],
  ['You are a researcher composing custom multi-turn attacks in Python, including audio converters.', 'PyRIT', S.pyrit],
  ['You need inline runtime filtering of prompts and responses on production traffic, as a managed service.', 'Lakera Guard or Cisco AI Defense', S.lkGuard],
  ['You want a vendor-supported enterprise platform with runtime protection and a support contract.', 'Cisco AI Defense or Mindgard', S.ciscoDs],
]

export const limits: string[] = [
  'Holdfast does not filter production prompts or responses. Runtime blocking covers MCP tool calls through the guard; everything else is testing before and between releases.',
  'Holdfast does not score toxicity, bias or hallucination. Its rules prove what an agent did (a secret left, a file was read, a number was dialled), not how good an answer is.',
  'Phone-call tests run through Twilio only (no direct SIP trunk), and a spoken leak is judged from a transcript, so a canary spelled out aloud can be missed. LiveKit agents are attacked in a room through Ingress, but their spoken answer is not captured.',
  'There is no hosted edition and no commercial support. You run it, in your cloud.',
]
