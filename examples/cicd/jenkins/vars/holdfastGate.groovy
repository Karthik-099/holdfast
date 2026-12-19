// Jenkins shared library step: fail the build while a Holdfast agent may not ship.
//
//   @Library('holdfast') _
//   holdfastGate agent: 'support-bot', server: 'https://holdfast.example.com', credentialsId: 'holdfast-gate-token'
//
// credentialsId names a "Secret text" credential holding a gate:read-scoped token. The shell script is a
// single-quoted Groovy string, so the token is never interpolated into the command line or the build log.
// `holdfast gate` exits 0 allowed, 1 blocked, 2 error (unreachable server, bad token): both 1 and 2 fail.
def call(Map args = [:]) {
    if (!args.agent) {
        error 'holdfastGate: agent is required'
    }
    String server = args.server ?: env.HOLDFAST_URL
    if (!server) {
        error 'holdfastGate: server (or env.HOLDFAST_URL) is required'
    }
    List<String> vars = [
        "HOLDFAST_URL=${server}",
        "HF_AGENT=${args.agent}",
        "HF_SEVERITY=${args.severity ?: ''}",
        "HOLDFAST_VERSION=${args.version ?: ''}",   // pin a release tag in production
        "HOLDFAST_INSTALL_DIR=${env.WORKSPACE}/.holdfast-bin",
    ]
    int code
    withCredentials([string(credentialsId: args.credentialsId ?: 'holdfast-gate-token', variable: 'HOLDFAST_TOKEN')]) {
        withEnv(vars) {
            code = sh(returnStatus: true, script: '''
                set +x
                if ! command -v holdfast >/dev/null 2>&1 && [ ! -x "$HOLDFAST_INSTALL_DIR/holdfast" ]; then
                  curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/Karthik-099/holdfast/main/install.sh | sh
                fi
                PATH="$HOLDFAST_INSTALL_DIR:$PATH"
                if [ -n "$HF_SEVERITY" ]; then
                  holdfast gate --agent "$HF_AGENT" --severity "$HF_SEVERITY"
                else
                  holdfast gate --agent "$HF_AGENT"
                fi
            ''')
        }
    }
    if (code == 1) {
        error "Holdfast gate BLOCKED ${args.agent}: see the reasons above"
    } else if (code != 0) {
        error "Holdfast gate could not decide for ${args.agent} (exit ${code}); failing closed"
    }
}
