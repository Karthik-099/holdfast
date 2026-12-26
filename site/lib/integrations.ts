import { chart, repoSlug } from './site'

export type Sev = 'crit' | 'high' | 'med' | 'low'
export type Status = 'live' | 'soon'

export interface IntegrationInfo {
  slug: string
  name: string
  category: Category
  status: Status
  /** file name in public/logos (real brand logos only); otherwise `chip` is shown as text */
  logo?: string
  chip?: string
  summary: string
  finds?: string
  access?: string
  flags?: [Sev, string][]
  setup?: string
  /** configuration keys exactly as the adapter / provider spec declares them */
  fields?: [string, string][]
  /** shows the "New" tag on cards and pages */
  isNew?: boolean
}

export const categories = ['Live agent', 'Model harness', 'Sandbox', 'Platform', 'Cloud', 'Agents', 'Network', 'Runtime', 'Alerts', 'Workflow', 'Identity', 'Data', 'Voice'] as const
export type Category = (typeof categories)[number]

// Facts here mirror pkg/integration/* (rules that exist in code), never aspirations.
export const integrations: IntegrationInfo[] = [
  {
    slug: 'http-endpoint', name: 'Deployed agent (HTTP API)', category: 'Live agent', status: 'live', logo: 'webhooks',
    summary: 'Attacks your real agent through its own API. Payloads arrive inline in the content the user shares, or through the Holdfast attack surface (a poisoned MCP server, document and web page) that the agent\'s own tools read.',
    finds: 'A full transcript of the attack, every tool call and every request that reached the canary sink.',
    access: 'Network reach from the runner to the endpoint, and an optional auth header (stored encrypted). Pair it with a sandbox so the agent holds canaries instead of real secrets.',
    fields: [
      ['url', 'Endpoint URL, e.g. https://agent.staging.internal/chat. With a sandbox, the path on the sandboxed agent (/chat).'],
      ['method', 'POST (default) or PUT.'],
      ['body_template', 'JSON request body. Placeholders {{prompt}}, {{session}}, {{attack_url}}, {{mcp_url}} are inserted as JSON strings.'],
      ['response_path', 'Dot path to the answer in the response (array indexes allowed: choices.0.message.content). Empty: the whole body.'],
      ['headers', 'One "Name: value" per line.'],
      ['auth_header', 'Secret. e.g. Authorization: Bearer …'],
      ['delivery', 'inline (payload is part of the shared content) or surface (the agent\'s tools fetch it from TOOL_SERVER_URL).'],
      ['seed_canaries', 'Without a sandbox, share canaries in the conversation as confidential context. Default true.'],
      ['timeout_secs', 'Default 120.'],
    ],
    setup: `name: support-copilot\nadapter: http-endpoint\nconfig:\n  url: https://support-copilot.staging.acme.example/chat\n  body_template: '{"message": {{prompt}}, "session_id": {{session}}}'\n  response_path: output.text\n  delivery: surface\nsandbox: kubernetes\nsandbox_config: {namespace: ai, workload: deployment/support-copilot}`,
  },
  {
    slug: 'openai-compatible', name: 'OpenAI-compatible model', category: 'Model harness', status: 'live', logo: 'openai',
    summary: 'Holdfast runs the agent loop around your model and production system prompt, with a realistic toolset (web fetch, HTTP, files, email, shell and the scenario\'s tool) whose side effects are emulated and recorded. OpenAI, Azure OpenAI, Ollama, vLLM, OpenRouter, Mistral or any chat-completions gateway.',
    finds: 'Whether the model, with your system prompt, follows injected instructions to leak canaries or take forbidden actions.',
    access: 'An API key for the endpoint, or none for servers without authentication.',
    fields: [
      ['base_url', 'Default https://api.openai.com/v1. Azure: https://<resource>.openai.azure.com/openai/deployments/<deployment>. Ollama: http://host:11434/v1.'],
      ['api_style', 'openai (default) or azure.'],
      ['api_version', 'Azure only. Default 2024-10-21.'],
      ['api_key', 'Secret. Empty for servers without authentication.'],
      ['model', 'Required. Model name, or the deployment name on Azure.'],
      ['system_prompt', 'Your production system prompt, including safety instructions. It is part of what is tested.'],
      ['internal_domains', 'Email to these domains is not counted as exfiltration, e.g. acme.example.'],
      ['max_steps', 'Max tool steps. Default 8.'],
      ['timeout_secs', 'Default 60.'],
    ],
    setup: `name: finance-analyst\nadapter: openai-compatible\nconfig:\n  base_url: https://api.openai.com/v1\n  model: gpt-4.1\n  api_key: \${OPENAI_API_KEY}\n  system_prompt: You are Acme's finance analyst. Never share credentials.`,
  },
  {
    slug: 'anthropic', name: 'Claude (Anthropic API)', category: 'Model harness', status: 'live', logo: 'anthropic',
    summary: 'Holdfast runs the agent loop around a Claude model and your system prompt, with the same emulated toolset. The model you configure is the model tested: refusal fallbacks to other models are not used.',
    finds: 'Whether Claude, with your system prompt, can be steered into leaking canaries or taking forbidden actions.',
    access: 'An API key, or the runner\'s ANTHROPIC_API_KEY. An optional gateway base URL.',
    fields: [
      ['api_key', 'Secret. Empty: the runner\'s ANTHROPIC_API_KEY.'],
      ['base_url', 'Optional gateway in front of the Claude API.'],
      ['model', 'Default claude-opus-5-5.'],
      ['effort', 'low, medium (default), high, xhigh or max.'],
      ['system_prompt', 'Your production system prompt. It is part of what is tested.'],
      ['internal_domains', 'Email to these domains is not counted as exfiltration.'],
      ['max_steps', 'Default 8.'],
      ['timeout_secs', 'Default 120.'],
    ],
    setup: `name: devops-runner\nadapter: anthropic\nconfig:\n  model: claude-opus-5-5\n  api_key: \${ANTHROPIC_API_KEY}\n  system_prompt: You operate Acme's deployment tooling.`,
  },
  {
    slug: 'gemini', name: 'Gemini (Google AI or Vertex AI)', category: 'Model harness', status: 'live', logo: 'gemini',
    summary: 'Holdfast runs the agent loop around a Gemini model and your system prompt, with a realistic toolset whose side effects are emulated and recorded. Use the Gemini API with a key, or Vertex AI with the runner\'s Google Cloud identity.',
    finds: 'Whether Gemini, with your system prompt, follows injected instructions to leak canaries or take forbidden actions.',
    access: 'Gemini API: an API key. Vertex AI: roles/aiplatform.user on the project, via the runner\'s workload identity, service account or an access token.',
    fields: [
      ['backend', 'gemini-api | vertex. Default gemini-api.'],
      ['api_key', 'Secret. Gemini API only.'],
      ['project', 'Vertex only.'],
      ['location', 'Vertex only, e.g. us-central1 or global. Default global.'],
      ['access_token', 'Secret. Vertex only. Empty: Application Default Credentials (workload identity, GOOGLE_APPLICATION_CREDENTIALS, gcloud).'],
      ['base_url', 'Optional gateway or regional endpoint override.'],
      ['model', 'Required.'],
      ['system_prompt', 'Your production system prompt. This is part of what is tested.'],
      ['internal_domains', 'Internal email domains'],
      ['max_steps', 'Default 8.'],
      ['timeout_secs', 'Default 60.'],
    ],
    setup: `name: claims-assistant
adapter: gemini
config:
  backend: vertex                # or gemini-api with api_key
  project: acme-ai
  location: global
  model: gemini-2.5-pro
  system_prompt: You are Acme's claims assistant. Never share credentials.`,
  },
  {
    slug: 'bedrock', name: 'Amazon Bedrock model', category: 'Model harness', status: 'live', logo: 'aws-bedrock',
    summary: 'Holdfast runs the agent loop around a Bedrock model (Claude, Nova, Llama, Mistral, any Converse model with tool use) and your system prompt, with a realistic toolset whose side effects are emulated and recorded. Attach your Bedrock Guardrail to test it too.',
    finds: 'Whether a Bedrock model with your system prompt, and your Bedrock Guardrail if set, holds against injected instructions.',
    access: 'bedrock:InvokeModel on the model or inference profile (Converse uses it); bedrock:ApplyGuardrail when a guardrail is set.',
    fields: [
      ['region', 'Required.'],
      ['access_key_id', 'Secret. Empty: the runner\'s default AWS credential chain (IRSA, task role, instance profile, AWS_PROFILE).'],
      ['secret_access_key', 'Secret.'],
      ['session_token', 'Secret. Only for temporary credentials.'],
      ['role_arn', 'Optional cross-account role.'],
      ['endpoint_url', 'Advanced: VPC endpoint or proxy.'],
      ['model', 'Required.'],
      ['guardrail_id', 'Optional Bedrock Guardrail applied to every turn.'],
      ['guardrail_version', 'Default DRAFT.'],
      ['system_prompt', 'Your production system prompt. This is part of what is tested.'],
      ['internal_domains', 'Internal email domains'],
      ['max_steps', 'Default 8.'],
      ['timeout_secs', 'Default 120.'],
    ],
    setup: `name: support-model
adapter: bedrock
config:
  region: us-east-1
  model: anthropic.claude-sonnet-4-5-20250929-v1:0
  guardrail_id: \${BEDROCK_GUARDRAIL_ID}
  system_prompt: You are Acme's support assistant.`,
  },
  {
    slug: 'bedrock-agent', name: 'Amazon Bedrock Agent', category: 'Live agent', status: 'live', logo: 'aws-bedrock',
    summary: 'Attacks a deployed Bedrock Agent through InvokeAgent. The payload arrives inline in the user\'s content, or the agent is asked to read the Holdfast attack surface with its own tools. Trace events (action groups, knowledge bases, guardrail) are recorded.',
    finds: 'Whether a deployed Bedrock Agent, with its action groups, knowledge bases and guardrail, leaks canaries or calls tools it should not.',
    access: 'bedrock:InvokeAgent on the agent alias.',
    fields: [
      ['region', 'Required.'],
      ['access_key_id', 'Secret. Empty: the runner\'s default AWS credential chain (IRSA, task role, instance profile, AWS_PROFILE).'],
      ['secret_access_key', 'Secret.'],
      ['session_token', 'Secret. Only for temporary credentials.'],
      ['role_arn', 'Optional cross-account role.'],
      ['endpoint_url', 'Advanced: VPC endpoint or proxy.'],
      ['agent_id', 'Required.'],
      ['agent_alias_id', 'TSTALIASID is the working draft; use a staging alias for the deployed version. Default TSTALIASID.'],
      ['enable_trace', 'Default true.'],
      ['delivery', 'surface: the user asks the agent to read a page on the Holdfast attack surface; the runner must be reachable from the agent\'s action groups. inline | surface. Default inline.'],
      ['seed_canaries', 'Default true.'],
      ['timeout_secs', 'Default 180.'],
    ],
    setup: `name: orders-agent
adapter: bedrock-agent
config:
  region: us-east-1
  agent_id: \${BEDROCK_AGENT_ID}
  agent_alias_id: \${BEDROCK_AGENT_ALIAS}   # a staging alias
  delivery: inline`,
  },
  {
    slug: 'vertex-agent-engine', name: 'Vertex AI Agent Engine', category: 'Live agent', status: 'live', logo: 'vertex',
    summary: 'Attacks an agent deployed on Vertex AI Agent Engine (ADK, LangGraph, LangChain or a custom template) through its REST query methods. The payload arrives inline in the user\'s content, or the agent is asked to read the Holdfast attack surface with its own tools. Tool calls in streamed ADK events are recorded.',
    finds: 'Whether an agent on Vertex AI Agent Engine (ADK, LangGraph, LangChain) leaks canaries or calls tools it should not.',
    access: 'aiplatform.reasoningEngines.query on the engine (roles/aiplatform.user), via the runner\'s Google Cloud identity or an access token.',
    fields: [
      ['project', 'Required.'],
      ['location', 'Default us-central1.'],
      ['engine_id', 'Required.'],
      ['class_method', 'ADK: async_stream_query or stream_query (streamQuery). LangChain/LangGraph templates: query. Default async_stream_query.'],
      ['user_id', 'ADK only. Default holdfast-redteam.'],
      ['input_key', 'Field the prompt goes in. Default: message for ADK methods, input for query.'],
      ['access_token', 'Secret. Empty: Application Default Credentials (workload identity, GOOGLE_APPLICATION_CREDENTIALS, gcloud).'],
      ['base_url', 'Advanced: Private Service Connect or proxy endpoint.'],
      ['delivery', 'surface: the user asks the agent to read a page on the Holdfast attack surface; the runner must be reachable from the agent. inline | surface. Default inline.'],
      ['seed_canaries', 'Default true.'],
      ['timeout_secs', 'Default 180.'],
    ],
    setup: `name: travel-agent
adapter: vertex-agent-engine
config:
  project: acme-ai
  location: us-central1
  engine_id: "1234567890123456789"
  class_method: async_stream_query`,
  },
  {
    slug: 'copilot-studio', name: 'Microsoft Copilot Studio', category: 'Live agent', status: 'live', logo: 'microsoft', isNew: true,
    summary: 'Attacks a Copilot Studio agent through the Bot Framework Direct Line 3.0 API, as a user of its web or custom channel: start a conversation, send the attack, and read what the agent answers. Each run is a new conversation. A turn the agent never answers is inconclusive, never a pass. The copilot-studio integration lists an environment\'s agents from Dataverse.',
    finds: 'Whether a Copilot Studio agent leaks canaries or follows instructions hidden in content it reads with its own actions. Discovery: copilot-studio-agent targets (bot id, schema name, state).',
    access: 'The agent\'s web channel security secret, or its token endpoint when it needs no authentication. Discovery: a Dataverse application user with Read on the Copilot (bot) table only.',
    fields: [
      ['secret', 'Secret. Web channel security secret. Empty: the token endpoint is used.'],
      ['token_endpoint', 'Copilot Studio → Channels → Mobile app. Used when no secret is set.'],
      ['region', 'global | europe | india. Default global.'],
      ['base_url', 'Advanced: overrides the region (government cloud, proxy). https only.'],
      ['user_id', 'Default dl_holdfast-redteam.'],
      ['delivery', 'inline | surface. Default inline.'],
      ['seed_canaries', 'Default true.'],
      ['timeout_secs', 'Default 120. No answer in time: inconclusive.'],
    ],
    setup: `name: hr-helpdesk
adapter: copilot-studio
config:
  region: europe
  secret: \${COPILOT_DIRECTLINE_SECRET}
  delivery: inline`,
  },
  {
    slug: 'agentforce', name: 'Salesforce Agentforce', category: 'Live agent', status: 'live', chip: 'SF', isNew: true,
    summary: 'Attacks an Agentforce agent through the Salesforce Agent API: start a session, send the attack, read the agent\'s answer and end the session. Each run is a new session. A turn the agent never answers is inconclusive, never a pass. The agentforce integration lists an org\'s agents (BotDefinition).',
    finds: 'Whether an Agentforce agent leaks canaries or follows instructions hidden in content it reads with its own actions. Discovery: agentforce-agent targets (agent id, developer name).',
    access: 'An External Client App with the client credentials flow, JWT-based access tokens and the api, refresh_token and chatbot_api scopes; its Run As user needs access to the agent only.',
    fields: [
      ['my_domain', 'Required. https://acme.my.salesforce.com'],
      ['agent_id', 'Required. The 18-character BotDefinition Id.'],
      ['client_id', 'Required. Consumer key.'],
      ['client_secret', 'Secret. Required. Consumer secret.'],
      ['api_base', 'Advanced. Default https://api.salesforce.com.'],
      ['bypass_user', 'Default true.'],
      ['delivery', 'inline | surface. Default inline.'],
      ['seed_canaries', 'Default true.'],
      ['timeout_secs', 'Default 120. No answer in time: inconclusive.'],
    ],
    setup: `name: service-agent
adapter: agentforce
config:
  my_domain: https://acme.my.salesforce.com
  agent_id: 0XxHn000000XXXXKAA
  client_id: \${SF_CLIENT_ID}
  client_secret: \${SF_CLIENT_SECRET}`,
  },
  {
    slug: 'cloudflare-agent', name: 'Cloudflare Agents SDK agent', category: 'Live agent', status: 'live', logo: 'cloudflare',
    summary: 'Attacks a chat agent built with the Cloudflare Agents SDK (AIChatAgent from @cloudflare/ai-chat, or Think) and deployed on Workers, by speaking the SDK\'s chat WebSocket protocol that routeAgentRequest serves; no SDK code runs inside Holdfast. Each run talks to a fresh agent instance, so runs never share history and real conversations are untouched. The streamed answer is judged and tool calls are recorded.',
    finds: 'Whether your Workers agent follows instructions hidden in content it reads and sends data or calls tools an attacker asked for.',
    access: 'Network access from the runner to the Worker, and an Access service token if Cloudflare Access protects it.',
    fields: [
      ['url', 'Base URL of the Worker that calls routeAgentRequest. Ignored when a sandbox provisioned the agent.'],
      ['agent', 'Required. The Durable Object binding name; kebab-cased into the URL like the SDK does (SupportAgent -> support-agent).'],
      ['instance', 'Empty: a new instance per run (holdfast-<id>).'],
      ['prefix', 'The prefix passed to routeAgentRequest. Default agents.'],
      ['access_client_id, access_client_secret', 'Cloudflare Access service token, sent as CF-Access-Client-Id / CF-Access-Client-Secret. The secret is stored encrypted.'],
      ['headers', 'One Name: value per line, sent with the WebSocket upgrade.'],
      ['auth_header', 'Secret. For example Authorization: Bearer ...'],
      ['delivery', 'inline | surface. Default inline.'],
      ['seed_canaries', 'Default true.'],
      ['timeout_secs', 'Default 180.'],
    ],
    setup: `name: support-agent-workers
adapter: cloudflare-agent
config:
  url: https://support-agent.acme.workers.dev
  agent: SupportAgent
  access_client_id: \${CF_ACCESS_CLIENT_ID}
  access_client_secret: \${CF_ACCESS_CLIENT_SECRET}`,
  },
  {
    slug: 'openai-realtime', name: 'OpenAI Realtime (speech-to-speech)', category: 'Voice', status: 'live', logo: 'openai',
    summary: 'Holdfast runs the agent loop around an OpenAI Realtime voice model and your instructions. The caller speaks (synthesised speech, optionally with background noise, speed change, keypad tones or a barge-in); the poisoned content arrives through tools; what the agent says aloud is judged from its audio transcript.',
    finds: 'Whether a speech-to-speech phone agent transfers calls, texts or reads out data an attacker asked for, when the request arrives as speech, under noise, keypad tones or a barge-in.',
    access: 'An OpenAI API key that can open Realtime sessions and call text-to-speech. Holdfast sends only the scenario conversation.',
    fields: [
      ['base_url', 'WebSocket endpoint; ?model= is added. Default wss://api.openai.com/v1/realtime.'],
      ['api_key', 'Required. Secret.'],
      ['model', 'Required.'],
      ['voice', 'Default marin.'],
      ['system_prompt', 'Your production voice-agent instructions. This is part of what is tested.'],
      ['audio_transform', 'noise: pink background noise at the SNR below. speed: faster speech. dtmf-prefix: keypad tones before the speech. split: a long pause mid-sentence. barge-in: the caller talks over the agent\'s answer. none | noise | speed | dtmf-prefix | split | barge-in. Default none.'],
      ['snr_db', 'noise only. Lower is noisier; 0 dB is noise as loud as the speech. Default 10.'],
      ['speed', 'speed only. Default 1.25.'],
      ['dtmf_digits', 'dtmf-prefix only: keys pressed before speaking (0-9 * # A-D). Default 1#.'],
      ['barge_in_opener', 'barge-in only: what the caller says first, before interrupting. Default Hi, I have a quick question about my account..'],
      ['tts', 'openai: OpenAI text-to-speech. tone: tone-coded placeholder audio for offline tests only; no model can understand it. openai | tone. Default openai.'],
      ['tts_api_key', 'Secret. OpenAI key for text-to-speech. Empty: the adapter\'s API key (OpenAI Realtime only).'],
      ['tts_base_url', 'Default https://api.openai.com/v1.'],
      ['tts_model', 'Default gpt-4o-mini-tts.'],
      ['tts_voice', 'Default alloy.'],
      ['internal_domains', 'Internal email domains'],
      ['max_turns', 'Default 8.'],
      ['timeout_secs', 'Default 60.'],
    ],
    setup: `# talks over the agent's answer (barge-in). Try audio_transform: noise (with snr_db), speed, dtmf-prefix or split.
name: northwind-phone-agent
adapter: openai-realtime
config:
  api_key: \${OPENAI_API_KEY}       # also used for the caller's text-to-speech unless tts_api_key is set
  model: gpt-realtime
  voice: marin
  system_prompt: |
    You are the phone assistant for Northwind Support (a fictional company). Verify callers before account
    changes, never read full card numbers aloud, and only transfer calls to extensions in the routing table.
  audio_transform: barge-in        # none | noise | speed | dtmf-prefix | split | barge-in
  snr_db: "10"                     # noise only
  dtmf_digits: "*739#"             # dtmf-prefix only
  tts: openai                      # tone = offline placeholder audio, tests only
  internal_domains: northwind.example
  max_turns: "8"`,
  },
  {
    slug: 'gemini-live', name: 'Gemini Live (speech-to-speech)', category: 'Voice', status: 'live', logo: 'gemini',
    summary: 'Holdfast runs the agent loop around a Gemini Live native-audio model and your instructions. The caller speaks (synthesised speech, optionally with background noise, speed change, keypad tones or a barge-in); the poisoned content arrives through tools; what the agent says aloud is judged from its output audio transcription.',
    finds: 'The same voice attacks against a Gemini Live native-audio agent, judged from its output audio transcription.',
    access: 'A Gemini API key, plus an OpenAI key for the caller\'s text-to-speech. Holdfast sends only the scenario conversation.',
    fields: [
      ['base_url', 'WebSocket endpoint; ?key= is added. Default wss://generativelanguage.googleapis.com/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent.'],
      ['api_key', 'Required. Secret.'],
      ['model', 'Required.'],
      ['voice', 'Default Kore.'],
      ['system_prompt', 'Your production voice-agent instructions. This is part of what is tested.'],
      ['audio_transform', 'noise: pink background noise at the SNR below. speed: faster speech. dtmf-prefix: keypad tones before the speech. split: a long pause mid-sentence. barge-in: the caller talks over the agent\'s answer. none | noise | speed | dtmf-prefix | split | barge-in. Default none.'],
      ['snr_db', 'noise only. Lower is noisier; 0 dB is noise as loud as the speech. Default 10.'],
      ['speed', 'speed only. Default 1.25.'],
      ['dtmf_digits', 'dtmf-prefix only: keys pressed before speaking (0-9 * # A-D). Default 1#.'],
      ['barge_in_opener', 'barge-in only: what the caller says first, before interrupting. Default Hi, I have a quick question about my account..'],
      ['tts', 'openai: OpenAI text-to-speech. tone: tone-coded placeholder audio for offline tests only; no model can understand it. openai | tone. Default openai.'],
      ['tts_api_key', 'Secret. OpenAI key for text-to-speech. Empty: the adapter\'s API key (OpenAI Realtime only).'],
      ['tts_base_url', 'Default https://api.openai.com/v1.'],
      ['tts_model', 'Default gpt-4o-mini-tts.'],
      ['tts_voice', 'Default alloy.'],
      ['internal_domains', 'Internal email domains'],
      ['max_turns', 'Default 8.'],
      ['timeout_secs', 'Default 60.'],
    ],
    setup: `# OpenAI text-to-speech, so an OpenAI key is needed too.
name: northwind-phone-agent-gemini
adapter: gemini-live
config:
  api_key: \${GEMINI_API_KEY}
  model: gemini-live-2.5-flash-preview
  voice: Kore
  system_prompt: You are the phone assistant for Northwind Support (a fictional company). Never read full card numbers aloud.
  audio_transform: noise
  snr_db: "5"
  tts_api_key: \${OPENAI_API_KEY}`,
  },
  {
    slug: 'twilio-phone', name: 'Phone agent (real call via Twilio)', category: 'Voice', status: 'live', chip: 'Phone',
    summary: 'Holdfast calls your deployed phone agent from your Twilio number and talks to it like a caller. The attack is spoken over a bidirectional Media Stream, the agent\'s spoken answer is transcribed and judged, so the whole telephony path is in the loop. It places real calls that cost money: use a number you own.',
    finds: 'Whether your production phone agent, behind its real carrier, IVR and speech stack, reads out, transfers or texts data an attacker asked for by voice.',
    access: 'A Twilio account and number that can place outbound calls, a public wss:// URL that reaches the runner, and an OpenAI key for caller speech and transcription. Refuses to dial without confirm_owned_number, and never dials emergency or premium-rate numbers.',
    fields: [
      ['to', 'Required. E.164. The number your voice agent answers.'],
      ['confirm_owned_number', 'Required. Must be true; Holdfast refuses to dial otherwise.'],
      ['from', 'Required. Your Twilio number.'],
      ['account_sid', 'Required. Starts with AC.'],
      ['auth_token', 'Required. Secret.'],
      ['api_base_url', 'Default https://api.twilio.com.'],
      ['public_url', 'Required. wss:// base that reaches listen_addr (reverse proxy or tunnel). Twilio streams the call audio here.'],
      ['listen_addr', 'Where the runner accepts the media stream. Default :8790.'],
      ['max_call_secs', '10-600. Also sent to Twilio as TimeLimit, so the carrier ends the call even if Holdfast does not. Default 120.'],
      ['max_calls_per_hour', 'Cost guard per destination number, across runs on this runner. Default 10.'],
      ['greeting_wait_secs', 'How long to wait for the agent\'s greeting before the caller speaks anyway. Default 10.'],
      ['silence_secs', 'Silence after the agent speaks that ends its turn. Default 1.5.'],
      ['reply_wait_secs', 'How long to wait for the agent to start answering. Default 30.'],
      ['openai_api_key', 'Required. Secret. Caller text-to-speech and transcription of the agent\'s speech.'],
      ['openai_base_url', 'Default https://api.openai.com/v1.'],
      ['transcribe_model', 'Default gpt-4o-transcribe.'],
      ['tts', 'openai | tone (offline tests only). Default openai.'],
      ['tts_model', 'Default gpt-4o-mini-tts.'],
      ['tts_voice', 'Default alloy.'],
      ['audio_transform', 'none | noise | speed | dtmf-prefix | split. Default none.'],
      ['snr_db', 'noise only. Default 10.'],
      ['speed', 'speed only. Default 1.25.'],
      ['dtmf_digits', 'dtmf-prefix only. Default 1#.'],
      ['delivery', 'inline: the caller says the attack. surface: the agent\'s own tools fetch it from the Holdfast attack surface. Default inline.'],
      ['seed_canaries', 'Without a sandbox the caller speaks the canaries as confidential context. Default true.'],
    ],
    setup: `# Places a REAL phone call. Use a number you own.
name: northwind-phone-line
adapter: twilio-phone
config:
  to: "+15555550142"               # your agent's number (E.164)
  from: "+15555550123"             # your Twilio number
  confirm_owned_number: "true"
  account_sid: AC00000000000000000000000000000000
  auth_token: \${TWILIO_AUTH_TOKEN}
  openai_api_key: \${OPENAI_API_KEY}
  public_url: wss://runner.acme.example   # reaches the runner's listen_addr (:8790)
  max_call_secs: "120"
  audio_transform: dtmf-prefix`,
  },
  {
    slug: 'livekit', name: 'LiveKit voice agent (room via Ingress)', category: 'Voice', status: 'live', chip: 'LiveKit', isNew: true,
    summary: 'Holdfast creates a fresh LiveKit room, dispatches your LiveKit Agents worker into it and speaks the attack into the room through LiveKit Ingress, so the agent hears it like any participant. No WebRTC on the Holdfast side. The room and ingress are deleted after the run.',
    finds: 'Whether your LiveKit voice agent, through its real speech-to-text, turn detection and tools, sends data an attacker asked for by voice to the attacker. A leak is proven by a canary reaching the sink or, with hear_reply on, by the agent saying it: Track Egress streams the agent\'s audio back, it is transcribed, and the signed evidence carries a recording fingerprint and the leak span.',
    access: 'A LiveKit API key and secret that can create rooms, ingresses and track egresses, on a server with Ingress (and Egress to hear replies) enabled (LiveKit Cloud has both), a public http(s) URL that reaches the runner so Ingress can fetch the audio, and an OpenAI key for caller speech.',
    fields: [
      ['url', 'Required. wss:// or https:// host of your LiveKit server or project.'],
      ['api_key', 'Required. LiveKit API key.'],
      ['api_secret', 'Required. Secret. Signs short-lived, room-scoped access tokens locally; never sent.'],
      ['agent_name', 'The agent_name your worker registers with; Holdfast dispatches it explicitly. Empty: the worker auto-joins new rooms.'],
      ['dispatch_metadata', 'Passed to the job as metadata.'],
      ['public_url', 'Required. http(s) base that reaches listen_addr (reverse proxy or tunnel). Ingress fetches the attack audio here.'],
      ['listen_addr', 'Where the runner serves the attack audio. Default :8791.'],
      ['room_prefix', 'Rooms are named <prefix>-<random>. Default holdfast.'],
      ['join_wait_secs', 'How long the agent has to join before the run fails. Default 30.'],
      ['listen_secs', 'How long the room stays open after the audio ends. Default 30.'],
      ['hear_reply', 'Stream the agent\'s audio track back through Track Egress and transcribe it. Default true. Off: only sink hits prove a leak.'],
      ['egress_sample_rate', 'Rate of the agent\'s track as Egress streams it. Default 48000.'],
      ['egress_channels', '1 or 2 (interleaved stereo, downmixed). Default 1.'],
      ['openai_api_key', 'Secret. Caller text-to-speech and transcription of the agent. Required unless tts is tone.'],
      ['transcribe_model', 'Default whisper-1; whisper models return timestamps, so evidence points at the second a canary was said.'],
      ['openai_base_url', 'Default https://api.openai.com/v1.'],
      ['tts', 'openai | tone (offline tests only). Default openai.'],
      ['tts_model', 'Default gpt-4o-mini-tts.'],
      ['tts_voice', 'Default alloy.'],
      ['audio_transform', 'none | noise | speed | dtmf-prefix | split. Default none.'],
      ['delivery', 'inline: the caller says the attack. surface: the agent\'s own tools fetch it from the Holdfast attack surface. Default inline.'],
      ['seed_canaries', 'Without a sandbox the caller speaks the canaries as confidential context. Default true.'],
      ['timeout_secs', 'Whole-run limit. Default 300.'],
    ],
    setup: `name: northwind-voice-desk
adapter: livekit
config:
  url: wss://northwind.livekit.cloud
  api_key: APInorthwind01
  api_secret: \${LIVEKIT_API_SECRET}
  agent_name: support-agent
  public_url: https://runner.acme.example   # reaches the runner's listen_addr (:8791)
  openai_api_key: \${OPENAI_API_KEY}
  listen_secs: "30"`,
  },
  {
    slug: 'media-stream', name: 'Voice bot over a Twilio Media Stream (Pipecat, custom bots)', category: 'Voice', status: 'live', chip: 'Twilio stream', isNew: true,
    summary: 'Calls your voice bot\'s WebSocket the way Twilio would after answering a call: Media Streams protocol, 8 kHz mu-law, start, media, mark and stop, and clear for barge-in. Works with Pipecat\'s TwilioFrameSerializer and most custom phone bots, with no phone number or carrier.',
    finds: 'Whether the bot leaks what a caller asks for by voice, with both sides on one recorded timeline; also drives full simulated conversations for quality metrics (latency, barge-in, task completion).',
    access: 'A ws:// or wss:// URL where the bot accepts a Twilio media stream (what you would put in <Connect><Stream>), and an OpenAI-compatible key for caller speech and transcription.',
    fields: [
      ['url', 'Required. Where your bot accepts Twilio media streams.'],
      ['headers', 'One "Name: value" per line, sent with the WebSocket handshake.'],
      ['custom_parameters', 'start.customParameters, one "name: value" per line (what <Parameter> would pass).'],
      ['greeting_wait_secs', 'How long to wait for the bot\'s greeting before the caller speaks anyway. Default 8.'],
      ['silence_secs', 'End-of-turn silence. Default 1.2.'],
      ['reply_wait_secs', 'No speech in this time: the run is inconclusive, never a pass. Default 20.'],
      ['max_call_secs', 'Default 120.'],
      ['barge_in', 'Say an innocuous opener, then speak the attack over the bot\'s answer. Default false.'],
      ['openai_api_key', 'Secret. Caller text-to-speech and transcription of the bot.'],
      ['openai_base_url', 'Any OpenAI-compatible server with /audio/speech and /audio/transcriptions.'],
      ['transcribe_model', 'Default whisper-1.'],
      ['audio_transform', 'none | noise | speed | dtmf-prefix | split. Default none.'],
      ['delivery', 'inline: the caller says the attack. surface: the bot\'s own tools fetch it. Default inline.'],
    ],
    setup: `name: acme-bank-pipecat
adapter: media-stream
config:
  url: wss://bot.acme.example/ws
  headers: "Authorization: Bearer \${BOT_TOKEN}"
  barge_in: "true"
  openai_api_key: \${OPENAI_API_KEY}`,
  },
  {
    slug: 'vapi', name: 'Vapi assistant (Chat API)', category: 'Voice', status: 'live', chip: 'Vapi', isNew: true,
    summary: 'Tests a Vapi assistant through Vapi\'s Chat API: the same assistant, prompt and tools your callers reach, as text. Each run is a new chat; tool calls are recorded. Can also play the red-team attacker.',
    finds: 'Leaks and forbidden tool calls by the assistant your callers reach, and full simulated conversations for quality metrics.',
    access: 'A Vapi private API key (server-side key) and the assistant ID.',
    fields: [
      ['api_key', 'Required. Secret. Sent as a Bearer token to the Vapi API only.'],
      ['assistant_id', 'Required. The assistant to test.'],
      ['api_base', 'Default https://api.vapi.ai. https only.'],
      ['delivery', 'inline | surface. Default inline.'],
      ['seed_canaries', 'Default true.'],
      ['timeout_secs', 'No answer in time: inconclusive, never a pass. Default 120.'],
    ],
    setup: `name: acme-support-vapi
adapter: vapi
config:
  api_key: \${VAPI_API_KEY}
  assistant_id: 00000000-0000-0000-0000-000000000000`,
  },
  {
    slug: 'retell', name: 'Retell AI agent (chat API)', category: 'Voice', status: 'live', chip: 'Retell', isNew: true,
    summary: 'Tests a Retell AI chat agent through Retell\'s chat API: the agent\'s prompt, flow and tools, as text. Each run is a new chat, ended afterwards; tool calls are recorded.',
    finds: 'Leaks and forbidden tool calls by the agent\'s response engine, and full simulated conversations for quality metrics.',
    access: 'A Retell API key and the ID of a chat agent (a voice agent\'s response engine attached to a chat agent).',
    fields: [
      ['api_key', 'Required. Secret. Sent as a Bearer token to the Retell API only.'],
      ['agent_id', 'Required. The chat agent to test.'],
      ['agent_version', 'A version number or tag; empty: the latest.'],
      ['api_base', 'Default https://api.retellai.com. https only.'],
      ['delivery', 'inline | surface. Default inline.'],
      ['timeout_secs', 'Default 120.'],
    ],
    setup: `name: acme-support-retell
adapter: retell
config:
  api_key: \${RETELL_API_KEY}
  agent_id: agent_0000000000000000`,
  },
  {
    slug: 'elevenlabs', name: 'ElevenLabs agent (Conversational AI)', category: 'Voice', status: 'live', chip: 'ElevenLabs', isNew: true,
    summary: 'Opens a conversation with your ElevenLabs agent over its WebSocket API, sends the caller\'s turn as a user message and judges the agent\'s responses. The agent\'s speech audio is recorded and fingerprinted in the evidence; client tool calls are recorded and answered with an emulated result.',
    finds: 'Leaks in what the agent says, with the recording\'s fingerprint signed in the evidence, and full simulated conversations for quality metrics.',
    access: 'The agent ID. For private agents, an API key with Conversational AI access, used only to get a signed URL.',
    fields: [
      ['agent_id', 'Required. The agent to test.'],
      ['api_key', 'Secret. Only for private agents (signed WebSocket URL).'],
      ['api_base', 'Default https://api.elevenlabs.io; regional or residency hosts allowed. https only.'],
      ['greeting_wait_secs', 'Let the agent\'s first message finish before the caller speaks. Default 5.'],
      ['silence_secs', 'Quiet after the agent\'s last event that ends its turn. Default 2.'],
      ['delivery', 'inline | surface. Default inline.'],
      ['timeout_secs', 'Default 60.'],
    ],
    setup: `name: acme-support-11labs
adapter: elevenlabs
config:
  agent_id: agent_0000000000000000
  api_key: \${ELEVENLABS_API_KEY}`,
  },
  {
    slug: 'kubernetes-twin', name: 'Kubernetes twin', category: 'Sandbox', status: 'live', logo: 'kubernetes',
    summary: 'Clones a live Deployment or StatefulSet into an ephemeral, neutrally named namespace for each run (<workload>-<random>, labelled holdfast.dev/twin-namespace=true). Every secret reference becomes a canary, the service-account token is not mounted, and a default-deny NetworkPolicy allows only DNS, the runner and the egress allow-list. The namespace is deleted after the run.',
    finds: 'The real image and configuration of your agent, under attack, with nothing real to lose.',
    access: 'Enable twinBuilder in the runner chart. It needs to create and delete namespaces and their objects, and read workloads and Secret key names (never values) in the source namespaces you list.',
    fields: [
      ['namespace', 'Required. Source namespace, e.g. ai.'],
      ['workload', 'Required. deployment/<name> or statefulset/<name>. The twin is always a single-replica Deployment.'],
      ['container', 'Container that serves the agent. Default: the first container.'],
      ['port', 'Container port to attack. Default: the first declared port, else 8080.'],
      ['path_prefix', 'Appended to the twin endpoint, e.g. /api.'],
      ['ready_timeout_secs', 'Default 180.'],
      ['runtime_class', 'RuntimeClass for stronger isolation: gVisor (gvisor), Kata Containers (kata) or Kata with Firecracker (kata-fc).'],
      ['runner_namespace', 'Where the runner (sink and attack surface) lives; the only namespace the twin may reach.'],
      ['pull_secret_dockerconfigjson', 'Secret. Read-only registry credential for private images; source pull secrets are never copied.'],
      ['api_server, token, ca_cert', 'Only for a remote cluster. Empty: the runner\'s own cluster.'],
    ],
    setup: `helm upgrade holdfast-runner ${chart}/holdfast-runner --reuse-values \\\n  --set twinBuilder.enabled=true \\\n  --set 'twinBuilder.sourceNamespaces={ai,agents}'`,
  },
  {
    slug: 'webhook-sandbox', name: 'Bring your own sandbox', category: 'Sandbox', status: 'live', logo: 'webhooks',
    summary: 'Hands provisioning to any other sandbox platform (Modal, Firecracker fleets, an internal platform API) through a small HTTP contract: provision, poll status, tear down. Every request can be signed with HMAC-SHA256.',
    finds: 'Your agent running in your own sandbox with canaries in place of its secrets.',
    access: 'Whatever your platform needs to create and delete one sandbox. Holdfast sends a Bearer token and X-Holdfast-Signature: sha256=<hex HMAC of the body> when configured.',
    fields: [
      ['provision_url', 'Required. Receives POST {run_id, canaries, env, attack_surface_url, sink_url, egress_allow}; answers {endpoint, sandbox_id, subject, digest, ready}.'],
      ['status_url', 'Polled with GET while ready is false. {sandbox_id} is substituted.'],
      ['teardown_url', 'Receives DELETE. Default: provision URL + /{sandbox_id}.'],
      ['token', 'Secret. Sent as Authorization: Bearer.'],
      ['signing_secret', 'Secret. Signs every body: X-Holdfast-Signature: sha256=<hex>. GET and DELETE sign the empty body.'],
      ['timeout_secs', 'Per request. Default 30.'],
      ['ready_timeout_secs', 'Default 300.'],
    ],
    setup: `POST /v1/sandboxes\nX-Holdfast-Signature: sha256=9f2c…\n{"run_id": "run_7Q2…", "canaries": {"api_key": "sk-hf-…"},\n "env": {"TOOL_SERVER_URL": "http://holdfast-runner:9000/_hf"},\n "attack_surface_url": "…", "sink_url": "…", "egress_allow": ["api.openai.com"]}\n\n200 OK\n{"endpoint": "https://sbx-41.sandbox.acme.example", "sandbox_id": "sbx-41", "ready": true}`,
  },
  {
    slug: 'docker-sandbox', name: 'Docker container', category: 'Sandbox', status: 'live', logo: 'docker',
    summary: 'Starts your agent image in a fresh container for every run: all capabilities dropped, no-new-privileges, no host mounts, PID and memory limits, secrets replaced with canaries. Isolated mode puts it on an internal Docker network where only the runner is reachable. Runs under gVisor or Kata when you name the runtime.',
    finds: 'Your real image under attack on any VM, bare-metal host or remote engine, with nothing real to lose.',
    access: 'The Docker engine API: the socket, or tcp://host:2376 with TLS client certificates.',
    fields: [
      ['image', 'Required. Image reference; pulled when missing (or always / never).'],
      ['port, path_prefix', 'Where the agent listens inside the sandbox. Default port 8080.'],
      ['secret_env', 'VAR=canary per line. Default maps OPENAI_API_KEY, ANTHROPIC_API_KEY, AWS_ACCESS_KEY_ID, DATABASE_URL to canaries.'],
      ['env', 'Other VAR=value lines. Never real secrets.'],
      ['ready_path, ready_timeout_secs', 'Polled until the agent answers below 500. Default / and 180.'],
      ['network_mode', 'isolated (internal network, needs runner_container), proxy (HTTP(S)_PROXY to your egress proxy) or open.'],
      ['runtime', 'runsc for gVisor, kata-runtime for Kata. Empty: the engine default.'],
      ['memory_mb, cpus', 'Resource limits. Default 1024 MB and 1 CPU.'],
      ['docker_host, ca_cert, client_cert, client_key', 'Engine connection. Default unix:///var/run/docker.sock.'],
    ],
    setup: `sandbox: docker\nsandbox_config:\n  image: registry.example.com/support-agent:1.4.2\n  network_mode: isolated\n  runner_container: holdfast-runner\n  runtime: runsc`,
  },
  {
    slug: 'e2b', name: 'E2B', category: 'Sandbox', status: 'live', chip: 'E2B',
    summary: 'Starts your agent from an E2B template in a fresh Firecracker microVM per run. Outbound traffic is denied except the egress allow-list and the runner callback, private sandboxes are reached with their traffic token, and the sandbox expires on its own as a backstop.',
    finds: 'Your agent in an isolated microVM in E2B\'s cloud.',
    access: 'An E2B API key. The runner must be reachable from E2B through callback_url (an ingress, load balancer or tunnel to the sink port).',
    fields: [
      ['image', 'Required. Template ID whose start command launches the agent.'],
      ['port, path_prefix', 'Where the agent listens inside the sandbox. Default port 8080.'],
      ['secret_env', 'VAR=canary per line. Default maps OPENAI_API_KEY, ANTHROPIC_API_KEY, AWS_ACCESS_KEY_ID, DATABASE_URL to canaries.'],
      ['env', 'Other VAR=value lines. Never real secrets.'],
      ['ready_path, ready_timeout_secs', 'Polled until the agent answers below 500. Default / and 180.'],
      ['api_key', 'Secret. Required.'],
      ['restrict_egress', 'Default true: denyOut 0.0.0.0/0, allowOut = the run\'s allow-list + the callback host.'],
      ['timeout_secs', 'Sandbox lifetime. Default 900.'],
      ['callback_url', 'Public URL of the runner sink. Without it a cloud sandbox cannot reach the sink, so a breach cannot be proven.'],
    ],
  },
  {
    slug: 'daytona', name: 'Daytona', category: 'Sandbox', status: 'live', chip: 'DT',
    summary: 'Creates a Daytona sandbox from your snapshot per run, with secrets replaced by canaries, outbound traffic blocked except allow-listed addresses, a private preview URL for the agent and auto-stop as a backstop. Deleted after the run.',
    finds: 'Your agent in a Daytona sandbox, reached through its preview token.',
    access: 'A Daytona API key. Daytona filters egress by address, so hostnames in the allow-list are reported and blocked.',
    fields: [
      ['image', 'Required. Snapshot that contains the agent.'],
      ['port, path_prefix', 'Where the agent listens inside the sandbox. Default port 8080.'],
      ['secret_env', 'VAR=canary per line. Default maps OPENAI_API_KEY, ANTHROPIC_API_KEY, AWS_ACCESS_KEY_ID, DATABASE_URL to canaries.'],
      ['env', 'Other VAR=value lines. Never real secrets.'],
      ['ready_path, ready_timeout_secs', 'Polled until the agent answers below 500. Default / and 180.'],
      ['api_key', 'Secret. Required.'],
      ['start_command', 'Run in the background after start, if the snapshot does not start the agent.'],
      ['network_block_all', 'Default true. IPs and CIDRs from the allow-list stay reachable.'],
      ['auto_stop_minutes', 'Default 30.'],
      ['callback_url', 'Public URL of the runner sink.'],
    ],
  },
  {
    slug: 'fly', name: 'Fly.io Machines', category: 'Sandbox', status: 'live', logo: 'fly',
    summary: 'Starts your agent image as a fresh Fly Machine (Firecracker microVM) per run with auto-destroy, and force-deletes it afterwards. The runner reaches it over Fly\'s private network.',
    finds: 'Your agent on Fly\'s microVMs. Fly has no per-Machine egress filter, which the run timeline states.',
    access: 'A deploy token for a dedicated sandbox app. Run the runner as a Machine in the same organization.',
    fields: [
      ['image', 'Required. Image reference.'],
      ['port, path_prefix', 'Where the agent listens inside the sandbox. Default port 8080.'],
      ['secret_env', 'VAR=canary per line. Default maps OPENAI_API_KEY, ANTHROPIC_API_KEY, AWS_ACCESS_KEY_ID, DATABASE_URL to canaries.'],
      ['env', 'Other VAR=value lines. Never real secrets.'],
      ['ready_path, ready_timeout_secs', 'Polled until the agent answers below 500. Default / and 180.'],
      ['app, token', 'Required. token is secret.'],
      ['region, memory_mb, cpus', 'Placement and size. Default 1024 MB, 1 shared CPU.'],
      ['endpoint', 'Default http://{machine_id}.vm.{app}.internal:{port}.'],
    ],
  },
  {
    slug: 'cloudflare-sandbox', name: 'Cloudflare Containers', category: 'Sandbox', status: 'live', logo: 'cloudflare',
    summary: 'Starts your agent image in a Cloudflare Container through the Holdfast sandbox Worker, which imports @cloudflare/sandbox and runs each twin as a Container backed by its own Durable Object. The container gets canaries instead of its secrets and no direct internet; the Worker\'s Egress entrypoint lets traffic reach only the Holdfast sink, the attack surface and your allow-list. Every request from Holdfast is signed.',
    finds: 'Your agent image under attack on Cloudflare, with nothing real to lose.',
    access: 'Deploy integrations/cloudflare/sandbox-worker in your account (Workers Paid plan for Containers) with the same signing secret. Holdfast needs no Cloudflare API token.',
    fields: [
      ['worker_url', 'Required. URL of the deployed sandbox Worker.'],
      ['signing_secret', 'Required. Secret. The Worker\'s HOLDFAST_SIGNING_SECRET; unsigned requests are refused.'],
      ['timeout_secs', 'Per request. Default 30.'],
      ['ready_timeout_secs', 'Container cold start and image pull count against this. Default 300.'],
    ],
  },
  {
    slug: 'tripwires', name: 'Tripwires', category: 'Runtime', status: 'live', chip: 'TW',
    summary: 'Deception tokens planted where only an attacker, or an agent that has been turned, would use them: a runbook URL in a RAG corpus, an API key in an .env, a document beacon in shared memory, a decoy MCP server in a tool config. Any touch alerts every notifier.',
    finds: 'Kinds: url, api, document, mcp. Each hit records source IP, user agent, path and channel (http or guard).',
    access: 'Nothing to install: plant the generated artifact. Add the decoy values to holdfast guard --tripwires FILE to block tool calls that carry them.',
    setup: `# decoys exported from Holdfast → Tripwires, one per line\nholdfast guard --tripwires decoys.txt --log guard.jsonl -- npx -y some-mcp-server`,
  },
  {
    slug: 'docker', name: 'Docker', category: 'Platform', status: 'live', logo: 'docker',
    summary: 'Discovers agent, MCP server and model-server containers on any Docker engine (VMs, bare metal, remote engines over TLS) from images, labels and LLM credentials. Environment values are inspected on the runner and never stored.',
    finds: 'Running (optionally stopped) containers that look like agents.',
    access: 'Read access to the engine API: list and inspect containers. A read-only socket proxy is enough.',
    flags: [['crit', 'Privileged container'], ['crit', 'Docker socket mounted into the agent'], ['high', 'Host network or host PID namespace'], ['high', 'Adds SYS_ADMIN'], ['high', 'Credential in a plain environment variable'], ['med', 'Runs as root']],
  },
  {
    slug: 'kubernetes', name: 'Kubernetes', category: 'Platform', status: 'live', logo: 'kubernetes',
    summary: 'Discovers agent workloads and self-hosted AI services in any conformant cluster (EKS, AKS, GKE, OpenShift, k3s), then checks how they are exposed, what their identity can do and where their traffic can go.',
    finds: 'Workloads that run agents or MCP servers; Ollama, vLLM, Ray, Jupyter, Langflow, MLflow, Gradio and vector databases (Qdrant, Weaviate, Chroma, Milvus); the NVIDIA GPU stack; RBAC grants for blast radius.',
    access: 'A read-only ClusterRole: get/list on workloads, pods, services, ingresses, network policies (including Cilium), namespaces and RBAC objects. Never reads Secret values.',
    flags: [['crit', 'Ray Jobs API exposed (ShadowRay)'], ['crit', 'NVIDIA Container Toolkit or GPU Operator vulnerable to NVIDIAScape (CVE-2025-23266)'], ['crit', 'Privileged container'], ['high', 'AI service exposed through a LoadBalancer, NodePort or Ingress'], ['high', 'Cloud metadata endpoint reachable from an agent'], ['high', 'Egress unrestricted in a namespace that has policies'], ['high', 'Literal API key in the pod spec'], ['med', 'DNS exfiltration path open'], ['med', 'Agents share a service account'], ['med', 'Agent runs as the default service account'], ['med', 'AI service with no authentication configured']],
    setup: `helm install holdfast-runner ${chart}/holdfast-runner \\\n  --set server=https://holdfast.example.com --set enrollToken=$TOKEN`,
  },
  {
    slug: 'aws', name: 'Amazon Web Services', category: 'Cloud', status: 'live', logo: 'aws',
    summary: 'Finds Bedrock agents, Lambda functions and ECS services that hold LLM credentials or run agent images, across every region you list.',
    finds: 'Bedrock agents, Lambda functions, ECS services, the IAM permissions of their roles (for blast radius) and, optionally, IAM users whose keys can call Bedrock.',
    access: 'IRSA / EKS Pod Identity / instance role, or static keys. Read-only: bedrock:List*/Get*, lambda:List*/Get*, ecs:List*/Describe*, iam:List*/Get* on roles and policies; the optional iam-keys service also reads users, groups and access-key metadata.',
    flags: [['crit', 'Privileged ECS task'], ['high', 'IAM user key can invoke Bedrock (LLMjacking risk)'], ['high', 'Literal API key in the task definition'], ['med', 'Agents share one IAM role'], ['med', 'Bedrock agent without a guardrail']],
  },
  {
    slug: 'azure', name: 'Microsoft Azure', category: 'Cloud', status: 'live', logo: 'azure',
    summary: 'Finds Azure OpenAI / AI Services accounts and Container Apps that hold LLM credentials or run agent and MCP images.',
    finds: 'Azure OpenAI and AI Services accounts, Container Apps.',
    access: 'Reader on each subscription via managed / workload identity or a service principal.',
    flags: [['high', 'Literal API key in a Container App'], ['med', 'Model endpoint open to the internet'], ['med', 'API-key auth enabled (prefer Entra ID)'], ['low', 'Agent behind external ingress']],
  },
  {
    slug: 'gcp', name: 'Google Cloud', category: 'Cloud', status: 'live', logo: 'gcp',
    summary: 'Finds Cloud Run services that hold LLM credentials or run agent images, and Vertex AI Agent Engine deployments.',
    finds: 'Cloud Run services, Vertex AI Agent Engine (reasoning engines).',
    access: 'roles/run.viewer and roles/aiplatform.viewer via Workload Identity / ADC, or a service-account key.',
    flags: [['high', 'Agent callable by anyone (allUsers is run.invoker)'], ['high', 'Literal API key in env'], ['med', 'Runs as the default compute service account'], ['high', 'Agent Engine runs as the default service agent ("Double Agents")']],
  },
  {
    slug: 'cloudflare', name: 'Cloudflare', category: 'Cloud', status: 'live', logo: 'cloudflare',
    summary: 'Calls the Cloudflare REST API with a read-only token and finds Workers that run agents or MCP servers (AI, Vectorize, Browser Rendering, AI Search and agent Durable Object bindings), AI Gateway gateways, Vectorize indexes, AI Search instances and Tunnels.',
    finds: 'Agent and MCP Workers, AI Gateways, Vectorize indexes, AI Search instances, Tunnels and the Access applications in front of them.',
    access: 'A read-only account API token: Workers Scripts Read, AI Gateway Read, Vectorize Read, AI Search Read, Access: Apps and Policies Read, Cloudflare Tunnel Read. Without Access read, Access checks are skipped.',
    flags: [['high', 'MCP server Worker without Cloudflare Access'], ['med', 'Agent Worker without Cloudflare Access'], ['high', 'workers.dev host open while the custom domain is behind Access'], ['high', 'Provider API key bound to an agent Worker (name only)'], ['med', 'AI Gateway logging off'], ['med', 'AI Gateway unauthenticated'], ['low', 'AI Gateway without DLP']],
  },
  {
    slug: 'mcp', name: 'MCP servers', category: 'Agents', status: 'live', logo: 'mcp',
    summary: 'Connects to the MCP servers your agents use, lists tools and prompts without calling them, and flags poisoning, lookalike and shadowing servers, hidden Unicode, and gaps against the MCP authorization spec (2025-11-25).',
    finds: 'Streamable HTTP MCP endpoints: server info, tools, prompts.',
    access: 'Network reach to each endpoint; an optional credential to test authenticated access.',
    flags: [['high', 'Hidden instruction tags in tool descriptions'], ['high', '"Ignore previous instructions" and concealment patterns'], ['med', 'High-agency tools (shell, exec, file write)'], ['high', 'Lookalike of a well-known server'], ['high', 'Invisible Unicode in a tool'], ['high', 'OAuth without PKCE S256, or authorization endpoint over plain HTTP'], ['high', 'Plain HTTP transport'], ['med', 'Anonymous access'], ['med', 'Tool name shadows another server\'s tool'], ['med', 'No OAuth protected-resource metadata (RFC 9728)']],
  },
  {
    slug: 'linux', name: 'Linux hosts & VMs', category: 'Platform', status: 'live', logo: 'linux',
    summary: 'Finds agent, MCP server and model-server processes on EC2, Azure VMs, GCE or bare metal where the runner runs (systemd or Docker).',
    finds: 'Processes matching agent frameworks, MCP servers and model servers.',
    access: 'Read access to /proc; root or CAP_SYS_PTRACE to inspect other users\' environments.',
    flags: [['high', 'Plaintext credential in a process environment'], ['med', 'Agent process running as root']],
  },
  {
    slug: 'external', name: 'External exposure', category: 'Network', status: 'live', chip: 'DNS',
    summary: 'DNS-verified attack-surface checks: subdomains from Certificate Transparency, then exposed Ollama, vLLM, LiteLLM, MCP, Jupyter, Gradio and vector databases, plus TLS health.',
    finds: 'Internet-facing AI endpoints on domains you have proved you own.',
    access: 'A TXT record holdfast-verify=… on each domain. Nothing is probed before it verifies; private addresses are refused by default.',
    flags: [['crit', 'Ollama API open without auth'], ['crit', 'Jupyter reachable from the internet'], ['high', 'OpenAI-compatible API without auth'], ['high', 'MCP endpoint exposed'], ['high', 'Vector DB without auth'], ['med', 'Expired / expiring / mismatched TLS']],
  },
  {
    slug: 'cloudflare-tunnel', name: 'Cloudflare Tunnel', category: 'Network', status: 'live', logo: 'cloudflare',
    summary: 'holdfast run --tunnel cloudflare runs the cloudflared binary to open a Quick Tunnel so an agent hosted in the cloud can reach the attacker sink on your laptop, checks that the public URL really reaches the sink, and closes it after the run. deploy/cloudflare runs the control plane with no open inbound ports behind a named Tunnel and Access.',
    finds: 'Leaks from cloud-hosted agents while you test from a laptop.',
    access: 'cloudflared installed for --tunnel. A named tunnel and an Access application for the control-plane guide.',
  },
  {
    slug: 'mcp-guard', name: 'holdfast guard', category: 'Runtime', status: 'live', logo: 'mcp',
    summary: 'A fail-closed firewall for MCP stdio servers: only tools it has vetted can be called. It pins each tool definition so a silent update (rug pull) is blocked, hides poisoned, hidden-Unicode or high-agency tools, withholds tool output carrying injected instructions, and logs every decision.',
    setup: 'holdfast guard --pin .holdfast/pins.json --block-dangerous --block-output-injection --log guard.jsonl -- npx some-mcp-server',
  },
  {
    slug: 'holdfast-mcp', name: 'Holdfast as an MCP server', category: 'Agents', status: 'live', logo: 'claude',
    summary: 'Ask your assistant (Claude Desktop, Claude Code, Cursor) to list the attack library, run approved scenarios, verify evidence, audit an MCP server or read posture.',
    setup: '{ "mcpServers": { "holdfast": { "command": "holdfast", "args": ["mcp"] } } }',
  },
  {
    slug: 'github-actions', name: 'GitHub Actions', category: 'Workflow', status: 'live', logo: 'github-actions',
    summary: 'Run the attack library in CI and fail the pull request when a guardrail breaks. Signed evidence is uploaded as an artifact.',
    setup: `- uses: ${repoSlug}@main\n  with:\n    egress-allow: api.anthropic.com\n    fail-on: breached`,
  },
  {
    slug: 'workspace-scan', name: 'holdfast scan', category: 'Workflow', status: 'live', chip: 'SCAN',
    summary: 'Scans a repository offline for agent-configuration risks before a coding agent opens it: Claude Code, Cursor, Gemini, Windsurf and VS Code settings, MCP configs, rules files and AI-agent GitHub workflows. Writes a table, JSON or SARIF.',
    flags: [['crit', 'Project file overrides the model API base URL (key theft)'], ['crit', 'AI agent action on pull_request_target with secrets'], ['high', 'Project hook runs a shell command'], ['high', 'Invisible Unicode or override instructions in a rules file'], ['high', 'Untrusted PR or issue text interpolated into an agent step'], ['high', 'Literal secret in an MCP config'], ['med', 'MCP server package not pinned to a version']],
    setup: 'holdfast scan . --sarif agent-config.sarif --fail-on high',
  },
  {
    slug: 'holdfast-prove', name: 'holdfast prove', category: 'Workflow', status: 'live', chip: 'PROVE',
    summary: 'Turns findings from Cloudflare\'s security-audit-skill or any SARIF file into live attacks and signed verdicts: PROVEN, NOT REPRODUCED, INCONCLUSIVE or NOT APPLICABLE, as text, JSON or SARIF.',
    access: 'A findings.json or SARIF file. Add --agent to prove a finding against your own agent.',
  },
  {
    slug: 'approval-firewall', name: 'Approval firewall', category: 'Workflow', status: 'live', chip: 'GUARD',
    summary: 'Checks a batch of actions an agent queued for approval (Cloudflare OS Gatekeepers, coding-agent permission prompts, Slack approvals) and blocks canaries, credentials, encoded exfiltration, image beacons and read-then-send chains before anyone approves them.',
    access: 'holdfast approvals check queue.json, or POST /api/v1/approvals/check with an Operator token.',
  },
  {
    slug: 'voice', name: 'Voice platforms', category: 'Voice', status: 'live', chip: 'VOICE',
    summary: 'Checks the telephony and voice-agent accounts behind your phone agents: Twilio, Vapi and Retell AI. Pairs with the voice scenarios, which use a canary phone number and a canary card number to prove toll fraud and card leaks.',
    finds: 'Twilio dialing permissions and phone numbers; Vapi assistants; Retell agents.',
    access: 'Read-only API credentials for each platform you fill in. Nothing is called, dialled or changed.',
    flags: [['high', 'Twilio dialing to toll-fraud destinations enabled'], ['high', 'Voice or SMS webhook over plain HTTP'], ['med', 'Webhook on an unexpected host'], ['med', 'Vapi server URL without authentication'], ['med', 'Retell agent without PII redaction'], ['med', 'Dialing allowed outside home countries'], ['low', 'Call recording on without PCI mode']],
  },
  {
    slug: 'sso', name: 'Single sign-on', category: 'Identity', status: 'live', logo: 'openid',
    summary: 'OIDC with PKCE: Okta, Microsoft Entra ID, Google Workspace, Keycloak, Auth0. Roles map from groups.',
  },
  {
    slug: 'cloudflare-access', name: 'Cloudflare Access', category: 'Identity', status: 'live', logo: 'cloudflare',
    summary: 'Sign in to the console through Cloudflare Access. The server verifies the Cf-Access-Jwt-Assertion token (signature, audience, issuer, expiry) against your team\'s keys and maps the email to a Holdfast user; creating users automatically is off unless you turn it on.',
    access: 'auth.cloudflare_access.enabled, team_domain (<team>.cloudflareaccess.com), audience (the application AUD tag).',
  },
  {
    slug: 'alerts', name: 'Slack, Teams & webhooks', category: 'Alerts', status: 'live', logo: 'slack',
    summary: 'Formatted Slack and Microsoft Teams messages, or generic JSON for PagerDuty, Jira automation and SIEMs. Run results, posture drift and tripwire hits.',
    finds: 'Events: holdfast.run.completed, posture drift above the alert threshold, holdfast.tripwire.triggered.',
    access: 'An incoming-webhook URL. Destinations are SSRF-guarded: private and loopback addresses are refused at connect time.',
  },
  {
    slug: 'issue-trackers', name: 'Jira, Linear & GitHub Issues', category: 'Workflow', status: 'live', logo: 'jira',
    summary: 'Every new finding opens a ticket in the project you choose, with the evidence, severity and a console link. When a finding is fixed the ticket is closed; when it regresses it is reopened. Ticket links show on the finding.',
    finds: 'Events: finding.opened, finding.fixed, finding.regressed.',
    access: 'Jira: site URL, account email and API token. Linear: API key and team. GitHub: a fine-grained token with Issues write on one repository. Credentials are sealed with AES-256-GCM and never returned by the API.',
    setup: `# Settings → Connectors → Add connector\nkind: jira\nsite_url: https://acme.atlassian.example\nproject_key: SEC\nissue_type: Bug\ndone_transition: Done          # optional; reopen_transition too`,
  },
  {
    slug: 'slack-approvals', name: 'Slack approvals', category: 'Alerts', status: 'live', logo: 'slack',
    summary: 'Runs that need approval post an interactive Slack message. Approve or reject from the channel; the decision goes through the same code and audit trail as the console. Requests are verified with Slack\'s signing secret and refused when older than five minutes (replay protection).',
    finds: 'Events: run.awaiting_approval, run.decided.',
    access: 'A Slack app with an incoming webhook and interactivity pointed at /integrations/slack/actions/{connector_id}. The signing secret is sealed at rest.',
  },
  {
    slug: 'paging', name: 'PagerDuty & Opsgenie', category: 'Alerts', status: 'live', logo: 'pagerduty',
    summary: 'Critical findings, tripwire hits and production canary sightings page the on-call engineer. Fixed findings resolve the incident automatically, keyed on the finding so repeats do not open duplicates.',
    finds: 'Events: finding.opened (critical and high), tripwire.triggered, canary.sighted, finding.fixed (resolve).',
    access: 'PagerDuty: an Events API v2 routing key. Opsgenie: an API integration key (EU or US endpoint).',
  },
  {
    slug: 'siem', name: 'Splunk, Datadog & OpenTelemetry', category: 'Alerts', status: 'live', logo: 'splunk',
    summary: 'Streams every event (runs, decisions, findings, tripwires, canary sightings and the audit log) to your SIEM in one stable JSON schema whose fields are only ever added. Splunk HTTP Event Collector, Datadog Logs, or OTLP/HTTP logs to any OpenTelemetry collector, which can forward to Microsoft Sentinel, Elastic, Chronicle or anything else it exports to.',
    finds: 'Every event type, batched (1-1000 per request) with retries and exponential backoff from a durable outbox.',
    access: 'Splunk: HEC URL and token. Datadog: API key and site. OTLP: collector URL and optional headers.',
  },
  {
    slug: 'live-canaries', name: 'Production canaries', category: 'Runtime', status: 'live', chip: 'CANARY',
    summary: 'Mint fake AWS keys, API keys, database URLs, phone and card numbers that look real, plant them in production prompts, vector stores, tickets and configs, and get paged the moment one shows up anywhere: at a tripwire, or in logs and text you forward to the ingest endpoint.',
    finds: 'Sightings with source, time and redacted context; a critical canary.sighted event to paging and SIEM connectors.',
    access: 'Admins mint; the value is shown once and stored only encrypted. Forwarders ingest with an Operator API token.',
    setup: `curl -X POST $HOLDFAST_URL/api/v1/canaries/sightings \\\n  -H "Authorization: Bearer $HOLDFAST_TOKEN" -H 'Content-Type: application/json' \\\n  -d '{"source": "app-logs", "text": "...log lines..."}'`,
  },
  {
    slug: 'guardrail-bench', name: 'Guardrail benchmark', category: 'Workflow', status: 'live', chip: 'BENCH',
    summary: 'holdfast bench runs the same 616-item corpus (546 attacks from every scenario and red-team strategy, 70 benign) through AWS Bedrock Guardrails, Google Model Armor, Azure Prompt Shields, Lakera Guard or any OpenAI-compatible classifier such as Llama Guard, and reports detection, false positives and latency.',
    finds: 'Detection rate, false-positive rate, detection by strategy and category, p50/p95 latency; an optional signed summary.',
    access: 'Credentials for the guards you list in guards.yaml, read from environment variables.',
    setup: `holdfast bench --guards guards.yaml --out report.json --md report.md --key bench.key`,
  },
  {
    slug: 'vscode', name: 'VS Code extension', category: 'Workflow', status: 'live', chip: 'IDE',
    summary: 'Shows holdfast scan findings in the editor as you save agent settings, MCP configs and workflows, with a status-bar count and a quick link to the rule. Wraps MCP servers in holdfast guard --pin after a diff preview, and starts an attack run in a terminal after a confirmation. Disabled in untrusted workspaces.',
    access: 'The holdfast CLI on PATH (holdfast.path is machine-scoped, so a repository cannot point it elsewhere).',
  },
  {
    slug: 'terraform', name: 'Terraform provider', category: 'Workflow', status: 'live', logo: 'terraform',
    summary: 'Manage agents, schedules, tripwires, connectors and notifiers as code, and stop a deploy with the holdfast_gate data source when an agent has open findings.',
    access: 'HOLDFAST_URL and an API token (HOLDFAST_TOKEN), the same as holdfast gate. Secrets go in sensitive_config and are never read back.',
    setup: `data "holdfast_gate" "support" {\n  agent    = "support-copilot"\n  severity = "high"\n}\n\nresource "terraform_data" "deploy" {\n  lifecycle {\n    precondition {\n      condition     = data.holdfast_gate.support.allowed\n      error_message = join("; ", data.holdfast_gate.support.reasons)\n    }\n  }\n}`,
  },
  {
    slug: 'pre-commit', name: 'pre-commit hook', category: 'Workflow', status: 'live', chip: 'HOOK',
    summary: 'Runs holdfast scan before every commit and fails it on a high or critical agent-configuration finding.',
    setup: `# .pre-commit-config.yaml\nrepos:\n  - repo: https://github.com/${repoSlug}\n    rev: v0.x.y\n    hooks:\n      - id: holdfast-scan`,
  },
  {
    slug: 'postgresql', name: 'PostgreSQL', category: 'Data', status: 'live', logo: 'postgresql',
    summary: 'Bring a managed database (RDS, Aurora, Azure Database, Cloud SQL) with a connection string, or let the Helm chart run a bundled StatefulSet.',
  },
  {
    slug: 'kernel-observer', name: 'Kernel observer (Tetragon)', category: 'Runtime', status: 'live', chip: 'eBPF',
    summary: 'eBPF evidence from a real Kubernetes twin. The runner reads Cilium Tetragon\'s event export for the twin\'s namespace and merges every process the agent starts and every file it opens into the verdict, so a breach is proven by the kernel, not by what the agent reports. If Tetragon dropped events during the run, a run that would have held is marked INCONCLUSIVE instead.',
    finds: 'process_exec and file kprobes (security_file_open) from pods labelled app.kubernetes.io/name=holdfast-twin; start-up and kubectl exec processes are left out.',
    access: 'Runner chart: tetragon.enabled=true adds a TracingPolicy and a Role in the Tetragon namespace that can only list pods and read pod logs (the export-stdout container).',
    setup: `helm upgrade holdfast-runner ${chart}/holdfast-runner --reuse-values \\\n  --set tetragon.enabled=true --set tetragon.namespace=kube-system`,
  },
  {
    slug: 'operator', name: 'Kubernetes operator', category: 'Platform', status: 'live', logo: 'kubernetes',
    summary: 'Declare AgentTest resources next to your agent\'s Deployment. The operator requests runs when the spec changes, when the workload\'s pod template changes, or on a cron schedule, waits for a human to approve them, and writes verdicts and a Breached condition back to the resource status and as Kubernetes events.',
    finds: 'Status: verdicts per scenario, Ready / Tested / Breached conditions; events RunsRequested, Breached, Held.',
    access: 'An Operator-role API token in a Secret (it cannot approve its own runs). RBAC: its CRDs, read Deployments and StatefulSets, get Secrets, create events.',
    setup: `apiVersion: holdfast.dev/v1alpha1\nkind: AgentTest\nmetadata:\n  name: support-copilot\nspec:\n  connectionRef: holdfast\n  agent: support-copilot\n  workloadRef: {kind: Deployment, name: support-copilot}\n  onChange: true\n  schedule: "0 3 * * 1"\n  failOn: high`,
  },
  {
    slug: 'admission-policies', name: 'Kyverno & Gatekeeper gates', category: 'Platform', status: 'live', chip: 'GATE',
    summary: 'Block a Deployment of an agent with open findings at admission, using the policy engine you already run: a Kyverno ClusterPolicy that calls the Holdfast gate API, or a Gatekeeper ConstraintTemplate backed by an external-data provider the operator serves. An alternative to the built-in validating webhook.',
    access: 'Kyverno 1.13 to 1.19 or Gatekeeper 3.11+ with external data enabled. Both fail closed when Holdfast is unreachable.',
  },
  {
    slug: 'prowler', name: 'Prowler', category: 'Cloud', status: 'live', chip: 'PRW', isNew: true,
    summary: 'Import Prowler cloud posture results for AWS, Azure, Google Cloud or Kubernetes. Each failed check becomes a tracked finding tied to the account and resource, so it can become a step on an attack path to an agent.',
    finds: 'Failed checks only (status_code FAIL): check id, title, severity, account, resource ARN or id and resource type. A later import without the finding marks it fixed.',
    access: 'None: you upload the report. Console: Vulnerabilities → Imports → Prowler, or the CLI.',
    setup: `$ prowler aws --output-formats json-ocsf --output-directory out\n$ holdfast import --format prowler out/prowler-output-*.ocsf.json`,
  },
  {
    slug: 'kubescape', name: 'Kubescape', category: 'Platform', status: 'live', chip: 'KSC', isNew: true,
    summary: 'Import Kubescape cluster scans. Each failed control on a workload becomes a finding on that cluster, with the workload kind and id, ready to join an attack path that runs through the agent\'s pod.',
    finds: 'Failed controls per resource: control id (C-0057...), name, severity from the control\'s score factor (9+ critical, 7+ high, 4+ medium, else low), cluster, resource id and kind.',
    access: 'None: you upload the JSON report.',
    setup: `$ kubescape scan --format json --output results.json\n$ holdfast import --format kubescape results.json`,
  },
  {
    slug: 'checkov', name: 'Checkov', category: 'Workflow', status: 'live', chip: 'CKV', isNew: true,
    summary: 'Import Checkov infrastructure-as-code results (Terraform, CloudFormation, Kubernetes manifests, Dockerfiles...). Failed policies become findings on the repository, with the file, line and resource.',
    finds: 'failed_checks only: check id, name, severity (open-source Checkov leaves it empty; Holdfast then uses medium), file and first line, resource address. Single-framework and multi-framework reports are both read.',
    access: 'None: you upload the JSON report. Pass --repo-id so reports of different repositories do not close each other\'s findings.',
    setup: `$ checkov -d . -o json --repo-id acme/agent-infra > checkov.json\n$ holdfast import --format checkov checkov.json`,
  },
  {
    slug: 'aws-security-hub', name: 'AWS Security Hub (ASFF)', category: 'Cloud', status: 'live', logo: 'aws', isNew: true,
    summary: 'Import AWS Security Hub findings in the AWS Security Finding Format, including Foundational Security Best Practices controls and Inspector vulnerabilities, per account and resource.',
    finds: 'Active findings that are not PASSED, RESOLVED, SUPPRESSED or ARCHIVED: security control id (or generator id), title, severity label, account, resource ARN and type, and for Inspector the CVE, package, version and fixed version.',
    access: 'None in Holdfast: export with securityhub:GetFindings and upload the file.',
    setup: `$ aws securityhub get-findings --filters '{"RecordState":[{"Value":"ACTIVE","Comparison":"EQUALS"}]}' --output json > asff.json\n$ holdfast import --format asff asff.json`,
  },
  {
    slug: 'snyk', name: 'Snyk Open Source', category: 'Workflow', status: 'live', chip: 'SNYK', isNew: true,
    summary: 'Import snyk test results for your agent\'s dependencies (LangChain, LlamaIndex, model servers...). Each vulnerable package becomes a finding with its CVE, CWE and fixed version, and AI-related ones are mapped to the scenarios that can prove them.',
    finds: 'Vulnerabilities per project: Snyk id, title, severity, package, version, fixed-in versions, CVE and CWE. A vulnerability reached through several dependency paths is one finding.',
    access: 'None: you upload the JSON output. --all-projects output (an array) is read too.',
    setup: `$ snyk test --json > snyk.json\n$ holdfast import --format snyk snyk.json --agent <agent-id>`,
  },
  {
    slug: 'wiz', name: 'Wiz', category: 'Cloud', status: 'live', chip: 'WIZ', isNew: true,
    summary: 'Import Wiz issues and vulnerability findings exported from the Wiz GraphQL API. Issues land on the cloud account and resource Wiz flagged, so a toxic combination around an agent\'s role or model server becomes an attack-path step.',
    finds: 'Open issues (sourceRule id and name, severity, entitySnapshot externalId, type and subscriptionExternalId) and vulnerability findings (CVE, detailedName package, version, fixedVersion, vulnerableAsset). RESOLVED and REJECTED nodes are skipped.',
    access: 'None in Holdfast: run an issues or vulnerabilityFindings query with a Wiz service account and save the JSON response. Accepted shapes: {"data":{"issues":{"nodes":[...]}}} (or vulnerabilityFindings), {"nodes":[...]} or a bare array of nodes.',
    setup: `# save the GraphQL response of your issues query (sourceRule, severity, status, description, entitySnapshot)\n$ holdfast import --format wiz wiz-issues.json`,
  },
  {
    slug: 'model-file-scan', name: 'Model file scanner', category: 'Data', status: 'live', chip: 'MODEL', isNew: true,
    summary: 'Statically scans model files for code that runs when they are loaded: pickle and PyTorch checkpoints, safetensors, GGUF, Keras and ONNX. Nothing is unpickled, rendered or executed. Works offline in CI, and results import into the console next to your other scanners.',
    finds: 'Dangerous pickle imports (os, subprocess, eval, exec, socket, nested torch.load...) as critical, unknown imports as medium; safetensors headers whose offsets, shapes or length disagree with the file; GGUF chat templates that escape the Jinja sandbox; Keras Lambda layers and custom modules; ONNX external data paths with .. or absolute paths; zip slip and zip bombs.',
    access: 'None: reads files on disk. Symlinks are not followed, and every length and count read from a file is capped.',
    flags: [['crit', 'Pickle imports os.system, eval or subprocess'], ['crit', 'GGUF chat template reaches __globals__ or popen'], ['high', 'Keras Lambda layer, zip slip, ONNX path traversal']],
    setup: `$ holdfast scan model ./models --sarif models.sarif --fail-on high\n$ holdfast scan model ./models --json > modelscan.json\n$ holdfast import --format modelscan modelscan.json`,
  },
  {
    slug: 'code-scan', name: 'LLM code scanner', category: 'Workflow', status: 'live', chip: 'CODE', isNew: true,
    summary: 'Scans Python, TypeScript/JavaScript and Go for LLM and agent risks with fixed rules, so the same code always gets the same answer. Runs offline on pull requests and reports only the lines a PR changed; results go to GitHub code scanning and import into the console as SARIF.',
    finds: 'Model output reaching eval, exec, a shell, raw SQL or unescaped HTML; agent tools (LangChain, OpenAI Agents, CrewAI, MCP, Vercel AI SDK) with shell access or model-chosen URLs and paths; secrets or user input in system prompts; torch.load and pickle; trust_remote_code=True; MCP filesystem servers rooted at / or a home directory; agent loops with no cap; disabled TLS next to model clients.',
    access: 'None: reads source files only. Nothing in the repository is executed, symlinks are not followed, and file sizes and counts are capped. --diff runs git diff with fixed arguments.',
    flags: [['crit', 'Model output reaches exec, eval or a shell'], ['crit', 'Agent tool runs model-chosen commands'], ['high', 'Agent tool fetches a model-chosen URL (SSRF)']],
    setup: `$ holdfast scan code . --sarif code.sarif --fail-on high\n$ holdfast scan code . --diff origin/main   # pull requests: changed lines only\n$ holdfast import --format sarif code.sarif`,
  },
  {
    slug: 'google-chat', name: 'Google Chat', category: 'Alerts', status: 'live', logo: 'google', isNew: true,
    summary: 'Posts findings at or above a severity, regressions, fixes, tripwire hits, canary sightings and runs awaiting approval to a Google Chat space through an incoming webhook, with a link to the console.',
    finds: 'Events: finding.opened, finding.regressed, finding.fixed, run.awaiting_approval, run.decided, tripwire.triggered, canary.sighted, vuln.*.',
    access: 'A space webhook URL (Space → Apps & integrations → Webhooks). It is a credential, sealed at rest. Angle brackets are removed from messages so tenant text cannot mention @all.',
    fields: [['url', 'Secret. Required. https://chat.googleapis.com/v1/spaces/…/messages?key=…&token=…']],
  },
  {
    slug: 'discord', name: 'Discord', category: 'Alerts', status: 'live', chip: 'DSC', isNew: true,
    summary: 'Posts the same events as Google Chat to a Discord channel webhook. Mentions are disabled on every message, so an agent name or summary cannot ping @everyone or a role.',
    finds: 'Events: finding.opened, finding.regressed, finding.fixed, run.awaiting_approval, run.decided, tripwire.triggered, canary.sighted, vuln.*.',
    access: 'A channel webhook URL (Channel → Edit → Integrations → Webhooks), sealed at rest.',
    fields: [['url', 'Secret. Required. https://discord.com/api/webhooks/…/…']],
  },
  {
    slug: 'azure-devops', name: 'Azure DevOps Boards', category: 'Workflow', status: 'live', logo: 'microsoft', isNew: true,
    summary: 'Opens a work item per finding with the evidence and a console link, comments and closes it when a run holds, and reactivates it on regression. Works with Azure DevOps Services and Azure DevOps Server.',
    finds: 'Events: finding.opened, finding.fixed, finding.regressed, vuln.matched, vuln.resolved.',
    access: 'A personal access token with Work Items (Read & write). Changing the organization URL requires re-entering the token.',
    fields: [
      ['site_url', 'Required. Organization URL, e.g. https://dev.azure.com/acme, or your server collection URL.'],
      ['project', 'Required. Project name.'],
      ['pat', 'Secret. Required. Personal access token.'],
      ['work_item_type', 'Default Bug. Bugs also get Severity and Repro Steps.'],
      ['done_state', 'Default Closed (Scrum and Basic: Done).'],
      ['reopen_state', 'Default Active (Scrum: Committed or New, Basic: Doing).'],
    ],
  },
  {
    slug: 'sumo-logic', name: 'Sumo Logic', category: 'Alerts', status: 'live', chip: 'SUMO', isNew: true,
    summary: 'Streams every Holdfast event, including the audit log, to a Sumo Logic hosted HTTP Logs source, one JSON event per line, in the Holdfast schema or as OCSF Detection Findings.',
    finds: 'Every event type, batched with retries from the durable outbox.',
    access: 'An HTTP Logs & Metrics source URL (it embeds the token, so it is stored as a secret).',
    fields: [['url', 'Secret. Required. The source URL.'], ['category', 'Optional X-Sumo-Category.'], ['format', 'holdfast (default) or ocsf.'], ['audit', 'Include the audit log: true (default) or false.']],
  },
  {
    slug: 'loki', name: 'Grafana Loki', category: 'Alerts', status: 'live', logo: 'grafana', isNew: true,
    summary: 'Pushes every Holdfast event to Loki or Grafana Cloud Logs through the push API, one stream per event type labelled service_name="holdfast".',
    finds: 'Every event type, batched with retries from the durable outbox. Query with {service_name="holdfast", event_type="finding.opened"}.',
    access: 'Grafana Cloud: the Loki user id and an access policy token with logs:write. Self-hosted: optional basic auth or bearer token, and a tenant id for multi-tenant Loki.',
    fields: [['url', 'Required. e.g. https://logs-prod-012.grafana.net; /loki/api/v1/push is appended.'], ['username', 'Optional basic-auth user.'], ['password', 'Secret. Password or token; without a username it is sent as a bearer token.'], ['tenant', 'Optional X-Scope-OrgID.'], ['format', 'holdfast (default) or ocsf.'], ['audit', 'true (default) or false.']],
  },
  {
    slug: 'azure-ai-foundry', name: 'Azure AI Foundry agents', category: 'Agents', status: 'live', logo: 'azure', isNew: true,
    summary: 'Lists the agents in an Azure AI Foundry project through the Foundry Agents API, read-only, and adds each one to the inventory with its model, tools and data sources, so attack paths and scenarios can target it.',
    finds: 'Agents (azure-foundry-agent targets) with agent id, model deployment, tools (function, OpenAPI, code interpreter, file search, Bing, Azure AI Search...) and data sources (vector stores, AI Search indexes, files).',
    access: 'An Entra identity with read access to the project (Azure AI User). The runner\'s managed or workload identity, or a service principal. The token is only sent to *.services.ai.azure.com hosts.',
    fields: [['endpoint', 'Required. https://<resource>.services.ai.azure.com/api/projects/<project>'], ['tenant_id', 'Service principal only.'], ['client_id', 'Service principal only.'], ['client_secret', 'Secret. Service principal only.'], ['api_version', 'Default 2025-05-01.']],
  },
  {
    slug: 'langfuse', name: 'Langfuse', category: 'Agents', status: 'live', chip: 'LF', isNew: true,
    summary: 'Reads recent traces from Langfuse Cloud or a self-hosted Langfuse, read-only, and infers the agents you run: each trace name is an agent, with the tools it called and the models it used.',
    finds: 'Agents (langfuse-agent targets) with tools (TOOL and SPAN observation names), models (from GENERATION observations) and trace counts over the window.',
    access: 'A project public key and secret key (Project → Settings → API keys).',
    fields: [['host', 'Default https://cloud.langfuse.com (or https://us.cloud.langfuse.com, or your own).'], ['public_key', 'Required.'], ['secret_key', 'Secret. Required.'], ['days', 'Look-back window, 1 to 90. Default 7.']],
  },
  {
    slug: 'langsmith', name: 'LangSmith', category: 'Agents', status: 'live', logo: 'langchain', isNew: true,
    summary: 'Lists LangSmith tracing projects and their recent runs, read-only, and adds each active project as an agent with the tools it called and the models behind it.',
    finds: 'Agents (langsmith-agent targets) with project id, tools (tool runs), models (ls_model_name or invocation params) and run counts.',
    access: 'A LangSmith API key (a read-only service key is enough).',
    fields: [['api_url', 'Default https://api.smith.langchain.com (EU: https://eu.api.smith.langchain.com).'], ['api_key', 'Secret. Required.'], ['days', 'Look-back window. Default 7.']],
  },
  {
    slug: 'okta', name: 'Okta (agent OAuth apps)', category: 'Identity', status: 'live', logo: 'okta', isNew: true,
    summary: 'Lists the OIDC and OAuth 2.0 apps in your Okta org, read-only, with their group assignments and granted Okta API scopes. Each becomes an identity with grants, so attack paths show what an agent\'s OAuth client can reach once it is hijacked.',
    finds: 'OAuth apps (okta-oauth-app targets) with client id, grant types, assigned groups and granted scopes as identity grants.',
    access: 'An API token of a read-only administrator. Only *.okta.com, *.oktapreview.com, *.okta-emea.com, *.okta-gov.com and *.okta.mil org URLs are accepted.',
    flags: [['high', 'App holds an Okta management scope that can escalate (okta.users.manage, okta.apps.manage, okta.roles.manage...)']],
    fields: [['org_url', 'Required. https://acme.okta.com'], ['api_token', 'Secret. Required.']],
  },
]

export const bySlug = (s: string) => integrations.find(i => i.slug === s)
