package install

import _ "embed"

// AgentScript is the canonical macOS/Linux one-click installer script served at /install/agent.sh.
//
//go:embed agent.sh
var AgentScript string
