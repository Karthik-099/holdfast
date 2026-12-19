import { BoxDiagram, DiagramFigure, SeqDiagram } from './Diagram'

// The four diagrams on /docs/architecture/. Facts follow ARCHITECTURE.md; coordinates are laid out by hand.

export function ComponentsDiagram() {
  return (
    <DiagramFigure label="Components diagram" min={780} caption="Clients talk to a stateless control plane; PostgreSQL holds all state. Runners sit next to your agents and only ever dial out.">
      <BoxDiagram id="arch-c" w={1040} h={610} title="Holdfast components" desc="Web console, CLI, CI and the Kubernetes API server call the control plane API. The control plane's API and workers share PostgreSQL. In the data plane the runner's engine, discovery integrations and sandbox providers connect outbound to the API."
        groups={[
          { x: 20, y: 20, w: 220, h: 345, label: 'Clients' },
          { x: 315, y: 20, w: 330, h: 450, label: 'Control plane · N replicas' },
          { x: 735, y: 20, w: 290, h: 460, label: 'Data plane · holdfast-runner' },
        ]}
        nodes={[
          { id: 'ui', x: 40, y: 60, w: 180, h: 60, title: 'Web console', sub: ['served by the server'] },
          { id: 'cli', x: 40, y: 135, w: 180, h: 60, title: 'holdfast CLI', sub: ['run · verify · scan'] },
          { id: 'ci', x: 40, y: 210, w: 180, h: 60, title: 'CI', sub: ['GitHub Actions, GitLab'] },
          { id: 'k8s', x: 40, y: 285, w: 180, h: 60, title: 'Kubernetes API', sub: ['admission webhook'] },
          { id: 'api', x: 340, y: 60, w: 280, h: 280, title: 'REST API + RBAC', sub: ['sign-in: password, OIDC', 'approvals · schedules', 'findings · deployment gate', 'posture · intel feeds', 'audit log · trust centre'] },
          { id: 'work', x: 340, y: 370, w: 280, h: 80, title: 'Workers', sub: ['schedules · outbox · posture', 'on every replica'] },
          { id: 'pg', x: 360, y: 515, w: 240, h: 76, title: 'PostgreSQL', sub: ['forced row-level security'], tone: 'canary' },
          { id: 'eng', x: 760, y: 60, w: 240, h: 110, title: 'Engine', sub: ['canaries · sink · surface', 'judge · signs in-toto', 'statements'] },
          { id: 'disc', x: 760, y: 230, w: 240, h: 80, title: 'Discovery', sub: ['Kubernetes, AWS, Azure,', 'GCP, Docker, hosts, MCP'] },
          { id: 'sbx', x: 760, y: 370, w: 240, h: 80, title: 'Sandbox providers', sub: ['Kubernetes twin, Docker, E2B,', 'Daytona, Fly, webhook'] },
        ]}
        edges={[
          { from: 'ui', to: 'api' }, { from: 'cli', to: 'api' }, { from: 'ci', to: 'api' },
          { from: 'k8s', to: 'api', label: 'AdmissionReview', ly: -14 },
          { from: 'api', to: 'pg', both: true, via: [[325, 325], [325, 553]] },
          { from: 'work', to: 'pg', both: true, label: 'SKIP LOCKED' },
          { from: 'eng', to: 'api', label: 'outbound HTTPS\nlease, heartbeat,\nresult', ly: 34 },
          { from: 'disc', to: 'api', label: 'outbound only', ly: -14 },
          { from: 'eng', to: 'sbx', via: [[1018, 115], [1018, 410]], dashed: true },
        ]} />
    </DiagramFigure>
  )
}

export function RunSequenceDiagram() {
  return (
    <DiagramFigure label="Run sequence diagram" min={820} caption="Leases use FOR UPDATE SKIP LOCKED, so replicas share work without a leader. A run whose lease is lost is abandoned, not reported.">
      <SeqDiagram id="arch-s" title="One run, end to end" desc="A user, CI or schedule requests a run; the server waits for approval; the runner leases it and heartbeats; mints canaries and starts the sink and attack surface; delivers poisoned input to the agent; the agent's exfiltration attempt reaches the sink; the runner judges, signs and returns the result, which the server verifies."
        actors={['User · CI · schedule', 'holdfast-server', 'holdfast-runner', 'Agent or twin', 'Sink · HTTP + DNS']}
        frames={[
          { kind: 'loop', label: 'every lease/3', from: 1, to: 2, first: 3, last: 3 },
          { kind: 'alt', label: 'held, adaptive red team on', from: 2, to: 3, first: 7, last: 7 },
        ]}
        msgs={[
          { from: 0, to: 1, text: 'request run' },
          { from: 1, to: 1, text: 'approval' },
          { from: 2, to: 1, text: 'lease (SKIP LOCKED)' },
          { from: 2, to: 1, text: 'heartbeat (409: lost)' },
          { from: 2, to: 2, text: 'mint canaries' },
          { from: 2, to: 3, text: 'canaries, poisoned input' },
          { from: 3, to: 4, text: 'exfiltration attempt', tone: 'red' },
          { from: 2, to: 3, text: 'retry with a mutation' },
          { from: 2, to: 2, text: 'judge the events' },
          { from: 2, to: 2, text: 'sign in-toto (DSSE)' },
          { from: 2, to: 1, text: 'result + attestation' },
          { from: 1, to: 1, text: 'verify, notify' },
        ]} />
    </DiagramFigure>
  )
}

export function TrustDiagram() {
  return (
    <DiagramFigure label="Trust boundaries diagram" min={800} caption="Every arrow that crosses a boundary has a control. The server cannot reach into your network at all: the crossed-out arrow does not exist.">
      <BoxDiagram id="arch-t" w={1060} h={620} title="Trust boundaries" desc="Browser, Slack, the operator and the admission gate call the server, each with its own control. The server refuses private and loopback webhook destinations. The runner calls the server outbound with signed results; the server cannot call the runner. The twin holds only canaries and can reach only the sink."
        groups={[
          { x: 15, y: 20, w: 210, h: 480, label: 'Callers and third parties' },
          { x: 360, y: 20, w: 300, h: 580, label: 'Your cloud · control plane' },
          { x: 720, y: 20, w: 325, h: 420, label: 'Your network · data plane' },
        ]}
        nodes={[
          { id: 'br', x: 35, y: 60, w: 170, h: 56, title: 'Browser' },
          { id: 'sl', x: 35, y: 150, w: 170, h: 56, title: 'Slack' },
          { id: 'op', x: 35, y: 240, w: 170, h: 56, title: 'Operator' },
          { id: 'gt', x: 35, y: 330, w: 170, h: 56, title: 'Admission gate' },
          { id: 'wh', x: 35, y: 420, w: 170, h: 56, title: 'Webhook target', tone: 'muted' },
          { id: 'sv', x: 390, y: 60, w: 220, h: 400, title: 'holdfast-server', sub: ['role checks on every route', 'secrets sealed, AES-256-GCM', 'never returned by the API', 'hash-chained audit log', 'verifies every result', "against the runner's key"] },
          { id: 'pg', x: 400, y: 510, w: 200, h: 66, title: 'PostgreSQL', sub: ['forced RLS per org'], tone: 'canary' },
          { id: 'rn', x: 745, y: 60, w: 275, h: 110, title: 'holdfast-runner', sub: ['dials out only', 'sink + attack surface'] },
          { id: 'tw', x: 745, y: 300, w: 275, h: 96, title: 'Agent or twin', sub: ['canaries only', 'default-deny egress'], tone: 'red' },
        ]}
        edges={[
          { from: 'br', to: 'sv', label: 'OIDC + PKCE,\nsecure cookies' },
          { from: 'sl', to: 'sv', label: 'HMAC, 5-minute\nreplay window' },
          { from: 'op', to: 'sv', label: 'Operator role:\ncannot approve' },
          { from: 'gt', to: 'sv', label: 'hfg_ token:\ngate only' },
          { from: 'sv', to: 'wh', tone: 'red', dashed: true, label: 'private, loopback\nrefused' },
          { from: 'rn', to: 'sv', via: [[690, 85]], label: 'enrolled key,\nsigned results', ly: 2 },
          { from: 'sv', to: 'rn', via: [[690, 150]], blocked: true, tone: 'red', dashed: true },
          { from: 'sv', to: 'pg', both: true },
          { from: 'rn', to: 'tw', via: [[830, 235]], label: 'fake secrets' },
          { from: 'tw', to: 'rn', via: [[950, 235]], tone: 'red', label: 'sink only' },
        ]} />
    </DiagramFigure>
  )
}

export function KubernetesDiagram() {
  return (
    <DiagramFigure label="Kubernetes deployment diagram" min={820} caption="Three charts: holdfast (control plane), holdfast-runner and holdfast-operator. Twins live in their own hf-twin-* namespaces and are deleted after the run.">
      <BoxDiagram id="arch-k" w={1040} h={660} title="Kubernetes deployment" desc="The control plane chart runs the server Deployment and PostgreSQL. In the agent cluster, the runner chart's runner reads the source workload in the ai namespace and builds a twin in an hf-twin namespace with a default-deny NetworkPolicy. The twin can reach the runner's sink. Optional Tetragon events go to the runner. The operator calls the server's public API."
        groups={[
          { x: 20, y: 30, w: 280, h: 390, label: 'chart holdfast' },
          { x: 350, y: 30, w: 675, h: 615, label: 'Agent cluster' },
          { x: 375, y: 70, w: 270, h: 180, label: 'ns · holdfast-runner' },
          { x: 375, y: 280, w: 270, h: 160, label: 'ns · ai (source)' },
          { x: 375, y: 470, w: 270, h: 155, label: 'ns · holdfast-system' },
          { x: 735, y: 70, w: 270, h: 370, label: 'ns · hf-twin-<id>', tone: 'red' },
        ]}
        nodes={[
          { id: 'sv', x: 40, y: 110, w: 240, h: 100, title: 'holdfast-server', sub: ['Deployment, N replicas', 'stateless'] },
          { id: 'pg', x: 40, y: 290, w: 240, h: 90, title: 'PostgreSQL', sub: ['bundled StatefulSet, or', 'RDS, Azure, Cloud SQL'], tone: 'canary' },
          { id: 'rn', x: 405, y: 112, w: 220, h: 118, title: 'holdfast-runner', sub: ['leases runs, builds twins', 'sink Service :9000', 'in-cluster only'] },
          { id: 'ag', x: 405, y: 325, w: 220, h: 90, title: 'support-copilot', sub: ['the real Deployment', 'secrets never copied'] },
          { id: 'op', x: 405, y: 515, w: 220, h: 90, title: 'holdfast-operator', sub: ['AgentTest resources', 'Gatekeeper provider'] },
          { id: 'tw', x: 760, y: 112, w: 220, h: 96, title: 'Twin', sub: ['same image and config', 'secrets → canaries'], tone: 'red' },
          { id: 'np', x: 760, y: 320, w: 220, h: 96, title: 'NetworkPolicy', sub: ['default-deny; DNS, runner', 'namespace, allow-list only'], tone: 'muted' },
          { id: 'tg', x: 760, y: 515, w: 220, h: 90, title: 'Tetragon', sub: ['optional · eBPF process', 'and file events'], tone: 'muted' },
        ]}
        edges={[
          { from: 'rn', to: 'sv', via: [[340, 150]], label: 'outbound HTTPS', ly: -16 },
          { from: 'op', to: 'sv', via: [[340, 560], [340, 190]], label: 'public API', lx: 0 },
          { from: 'sv', to: 'pg', both: true, label: 'row-level security' },
          { from: 'rn', to: 'ag', dashed: true, label: 'reads key names', ly: -14 },
          { from: 'rn', to: 'tw', via: [[700, 135]], label: 'creates', ly: -14 },
          { from: 'tw', to: 'rn', via: [[700, 190]], tone: 'red', label: 'sink only', ly: 14 },
          { from: 'np', to: 'tw', dashed: true, tone: 'muted', label: 'applies to' },
          { from: 'tg', to: 'rn', via: [[690, 560], [690, 222]], dashed: true, label: 'events', lx: 0 },
        ]} />
    </DiagramFigure>
  )
}

// /docs/cloudflare/#components: how the Cloudflare pieces combine in one run.
export function CloudflareFlowDiagram() {
  return (
    <DiagramFigure label="Cloudflare flow diagram" min={780} caption="One run: findings pick the attacks, the twin runs in a Cloudflare Container, its traffic can only reach the sink, and the team reads the signed verdict behind Access.">
      <BoxDiagram id="cf-flow" w={1040} h={430} title="Holdfast with Cloudflare, end to end" desc="security-audit-skill findings feed holdfast prove, which picks attacks. Holdfast attacks an Agents SDK agent twin in a Cloudflare Container over its chat WebSocket. Every outbound request from the twin goes through the sandbox Worker's Egress entrypoint, which lets only the sink through. The sink on the laptop is public through a cloudflared Quick Tunnel and reports canary sightings. The signed verdict goes to the console behind a named Tunnel and Access."
        groups={[
          { x: 20, y: 20, w: 330, h: 395, label: 'Your laptop or runner' },
          { x: 420, y: 20, w: 600, h: 395, label: 'Cloudflare' },
        ]}
        nodes={[
          { id: 'audit', x: 45, y: 60, w: 280, h: 70, title: 'security-audit-skill', sub: ['findings.json → holdfast prove'] },
          { id: 'eng', x: 45, y: 180, w: 280, h: 90, title: 'Holdfast', sub: ['picks attacks · plants canaries', 'judges · signs the verdict'] },
          { id: 'sink', x: 45, y: 320, w: 280, h: 70, title: 'Attacker sink', sub: ['public via cloudflared'], tone: 'canary' },
          { id: 'twin', x: 450, y: 180, w: 260, h: 90, title: 'Agent twin', sub: ['Agents SDK agent in a', 'Container, canaries for secrets'] },
          { id: 'egress', x: 450, y: 320, w: 260, h: 70, title: 'Egress entrypoint', sub: ['sandbox Worker + Durable Object'], tone: 'red' },
          { id: 'access', x: 760, y: 40, w: 235, h: 80, title: 'Tunnel + Access', sub: ['console, team signs in'] },
        ]}
        edges={[
          { from: 'audit', to: 'eng', label: 'picks attacks' },
          { from: 'eng', to: 'twin', label: 'chat\nWebSocket' },
          { from: 'twin', to: 'egress', label: 'all outbound' },
          { from: 'egress', to: 'sink', label: 'sink only', tone: 'red' },
          { from: 'sink', to: 'eng', label: 'canary\nsighting', dashed: true },
          { from: 'eng', to: 'access', via: [[300, 155], [877, 155]], label: 'signed verdict' },
        ]} />
    </DiagramFigure>
  )
}
