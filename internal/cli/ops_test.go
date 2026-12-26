package cli

import (
	"io"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/spf13/cobra"
)

// opNames are the operations without a command of their own name:
// notify.read_all is "notify read --all".
var opNames = map[api.Op]bool{api.OpNotifyReadAll: true,
	// the OIDC protocol endpoints, served over HTTP by the control service
	api.OpSSOOIDCDiscovery: true, api.OpSSOOIDCJWKS: true, api.OpSSOOIDCAuthorize: true, api.OpSSOOIDCToken: true, api.OpSSOOIDCUserInfo: true,
	// the link protocol: the control service sends its plans and asks after them
	api.OpPlanApply: true, api.OpStateSshd: true, api.OpStateOwned: true, api.OpStateService: true, api.OpStateUnits: true, api.OpStateLogs: true, api.OpStateStats: true, api.OpStateCollect: true, api.OpStateCandidates: true, api.OpStateHost: true, api.OpStateHostTelemetry: true, api.OpStateHostTop: true, api.OpStateRoots: true, api.OpStateDockerInventory: true, api.OpStateRuntimes: true, api.OpStateObject: true, api.OpStateProcess: true, api.OpStateAccounts: true, api.OpStateAuthKeys: true, api.OpStateBackupStream: true, api.OpStateRestoreStream: true, api.OpEventsFetch: true, api.OpEventsAck: true, api.OpPlanQuery: true, api.OpStateTarget: true, api.OpStateExt: true, api.OpExtStart: true, api.OpStateExtTask: true, api.OpSessionExec: true,
	// the control service asks these over the link (no user command)
	api.OpSystemAgentSettings: true,
	// the control service's cert module reads the link CA's record, and its
	// remote CLI entry checks every client certificate
	api.OpSystemChannelCerts: true, api.OpSystemRemoteVerify: true,
	// the control service's ACME order asks the host agent for a key and its CSR
	api.OpSystemCertKeygen: true,
	api.OpSystemCertPlace:  true,
	api.OpSystemCertPrune:  true,
	// the control service's background renewal (principal system:cert-renew)
	api.OpCertRenew: true,
	// the reconciler's automatic correction (principal system:reconcile)
	api.OpReconcileCorrect: true,
	// the re-delivery after a secret rotation (principal system:secret-rotation)
	api.OpServiceRedeliver:     true,
	api.OpServiceDiscoverySync: true,
	// the node session protocol: an enrolled node reports to its hub
	api.OpNodeHeartbeat: true, api.OpNodeInventoryReport: true, api.OpNodeHostCapabilitiesReport: true, api.OpNodeDesiredGet: true, api.OpNodeDesiredAck: true, api.OpNodeWorkReport: true, api.OpNodeDescribe: true, api.OpNodeNotifyReport: true, api.OpNodeBackupGrant: true, api.OpNodeBackupReport: true,
	// the control service asks for the promotion after resealing at its start
	api.OpSystemControlRekeyPromote: true}

// localCommands run on this host alone, without an operation: the
// remote host makes its key and certificate request.
var localCommands = map[string]bool{"cert remote-cli request": true}

// opOf maps a command path to its operation name: the path joined by ".",
// "-" written "_", and top-level commands under "system.".
func opOf(path []string) api.Op {
	if len(path) == 1 {
		path = []string{"system", path[0]}
	}
	return api.Op(strings.ReplaceAll(strings.Join(path, "."), "-", "_"))
}

// One name per concept: every command is named after its operation and
// every operation a user can issue has a command.
func TestCommandsMatchOperations(t *testing.T) {
	root := NewRoot(io.Discard, strings.NewReader(""), "en")
	seen := map[api.Op]bool{}
	var walk func(c *cobra.Command, path []string)
	walk = func(c *cobra.Command, path []string) {
		for _, k := range c.Commands() {
			p := append(append([]string{}, path...), k.Name())
			if k.HasSubCommands() {
				if op := opOf(p); api.Ops[op].New != nil {
					seen[op] = true
				}
				walk(k, p)
				continue
			}
			if localCommands[strings.Join(p, " ")] {
				continue
			}
			op := opOf(p)
			if _, ok := api.Ops[op]; !ok {
				t.Errorf("command %q has no operation %s", strings.Join(p, " "), op)
			}
			seen[op] = true
		}
	}
	walk(root, nil)
	for op := range api.Ops {
		if !seen[op] && !opNames[op] {
			t.Errorf("operation %s has no command", op)
		}
		if seen[op] && opNames[op] {
			t.Errorf("operation %s is listed as an exception but has a command", op)
		}
	}
}
