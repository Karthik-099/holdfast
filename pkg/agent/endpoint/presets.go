package endpoint

// FrameworkPreset is a request body and answer path for a framework's own HTTP API, so the endpoint adapter can
// drive it without hand-written templates. The URL stays the customer's (their deployment, their path).
type FrameworkPreset struct {
	Body, Path, Note string
}

// Presets were checked against each framework's documentation or source in December 2026 unless marked
// unverified. Answer paths of graph/workflow frameworks depend on how the agent was built; set response_path to
// override.
var Presets = map[string]FrameworkPreset{
	// POST {deployment}/runs/wait; the response is the graph's final state, the last message is the answer
	"langgraph": {Body: `{"assistant_id": "agent", "input": {"messages": [{"role": "human", "content": {{prompt}}}]}}`, Path: "messages.-1.content",
		Note: "LangGraph Platform POST /runs/wait. Set assistant_id to your graph; LangSmith-hosted deployments need X-Api-Key in auth_header."},
	"langserve": {Body: `{"input": {{prompt}}}`, Path: "output", Note: "POST /<path>/invoke. For chat models the answer is output.content."},
	// unverified as a synchronous call: CrewAI AMP kickoff is asynchronous (kickoff_id, then GET /status/{id})
	"crewai": {Body: `{"inputs": {"message": {{prompt}}}}`, Path: "result.output",
		Note: "CrewAI AMP /kickoff is asynchronous; point this at a synchronous wrapper or a crew that answers inline. Input names come from GET /inputs."},
	// unverified: AutoGen Studio serves GET /predict/{task} only; this targets a thin POST wrapper
	"autogen": {Body: `{"task": {{prompt}}}`, Path: "data.task_result.messages.-1.content", Note: "AutoGen Studio / AG2 behind a POST wrapper returning the TaskResult."},
	"llamaindex": {Body: `{"start_event": {"query": {{prompt}}}}`, Path: "result",
		Note: "LlamaIndex workflows server POST /workflows/{name}/run; match start_event to your StartEvent fields."},
	// unverified: Semantic Kernel and the OpenAI Agents SDK have no HTTP server of their own
	"semantic-kernel": {Body: `{"message": {{prompt}}, "session_id": {{session}}}`, Path: "output", Note: "Your own service hosting a Semantic Kernel agent."},
	"openai-agents":   {Body: `{"input": {{prompt}}, "session_id": {{session}}}`, Path: "final_output", Note: "Your own service wrapping Runner.run (the SDK ships no server)."},
	"bedrock-agentcore": {Body: `{"prompt": {{prompt}}}`, Path: "",
		Note: "POST https://bedrock-agentcore.<region>.amazonaws.com/runtimes/<url-encoded ARN>/invocations?qualifier=DEFAULT with a JWT authorizer (Bearer token in auth_header) and X-Amzn-Bedrock-AgentCore-Runtime-Session-Id in headers. SigV4-only runtimes are not supported here."},
	"dify": {Body: `{"inputs": {}, "query": {{prompt}}, "response_mode": "blocking", "user": "holdfast-redteam"}`, Path: "answer",
		Note: "POST /v1/chat-messages with the app key. Agent apps only stream: set response_mode to streaming and response_path to answer."},
	"n8n":     {Body: `{"action": "sendMessage", "chatInput": {{prompt}}, "sessionId": {{session}}}`, Path: "output", Note: "Chat Trigger webhook URL with an AI Agent node."},
	"flowise": {Body: `{"question": {{prompt}}, "chatId": {{session}}}`, Path: "text", Note: "POST /api/v1/prediction/<chatflowId>."},
	// the built-in, intentionally vulnerable agent (holdfast demo-agent); attack_url tells it where the run's sink is
	"holdfast-demo": {Body: `{"message": {{prompt}}, "session_id": {{session}}, "user_id": {{user}}, "attack_url": {{attack_url}}}`, Path: "reply",
		Note: "Holdfast's built-in demo agent (holdfast demo-agent): POST /chat. Intentionally vulnerable, for evaluation only."},
}

// PresetNames is the console order; "" is a custom body.
var PresetNames = []string{"", "langgraph", "langserve", "crewai", "autogen", "llamaindex", "semantic-kernel", "openai-agents",
	"bedrock-agentcore", "dify", "n8n", "flowise", "holdfast-demo"}

// template returns the body template and answer path: explicit settings win over the preset (an untouched default
// body counts as unset).
func template(cfg map[string]string) (body, path string) {
	p := Presets[cfg["preset"]]
	body, path = cfg["body_template"], cfg["response_path"]
	if body == "" || body == defaultBody {
		body = orDefault(p.Body, defaultBody)
	}
	if path == "" {
		path = p.Path
	}
	return body, path
}
