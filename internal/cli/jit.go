package cli

import (
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/spf13/cobra"
)

func (e *env) jitCmd() *cobra.Command {
	var nodeID, hostUser, reason string
	var ttl int
	req := e.yesFlag(&cobra.Command{
		Use:   "request",
		Short: "request a time-bounded JIT privilege grant on a node",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if err := e.confirm("cli.confirm.jit.request", map[string]string{"user": hostUser, "node": nodeID}); err != nil {
				return err
			}
			var r api.JITGrantInfo
			p := api.JITGrantRequestParams{NodeID: nodeID, HostUser: hostUser, Reason: reason, TTLSeconds: ttl}
			return e.call(api.OpJITGrantRequest, p, &r, func() {
				e.say("cli.status.jit.grant", map[string]string{"id": r.ID, "state": r.State, "expires": time.Unix(r.ExpiresAt, 0).Format(time.RFC3339)})
			})
		},
	})
	req.Flags().StringVar(&nodeID, "node", "", "target node id")
	req.Flags().StringVar(&hostUser, "user", "", "host user")
	req.Flags().StringVar(&reason, "reason", "", "audit reason")
	req.Flags().IntVar(&ttl, "ttl", 900, "grant lifetime in seconds")

	revoke := e.yesFlag(&cobra.Command{
		Use:   "revoke ID",
		Short: "revoke an active JIT grant immediately",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpJITGrantRevoke, api.JITGrantRevokeParams{ID: a[0]}, "cli.confirm.jit.revoke", map[string]string{"id": a[0]})
		},
	})

	var listNode string
	list := &cobra.Command{
		Use:   "list",
		Short: "list JIT grants for a node",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r []api.JITGrantInfo
			return e.call(api.OpJITGrantList, api.JITGrantListParams{NodeID: listNode}, &r, func() {
				var rows [][]string
				for _, g := range r {
					rows = append(rows, []string{g.ID, g.NodeID, g.Account, g.HostUser, g.State, time.Unix(g.ExpiresAt, 0).Format(time.RFC3339)})
				}
				e.table("cli.table.jit", rows)
			})
		},
	}
	list.Flags().StringVar(&listNode, "node", "", "node id")

	grant := group("grant", "time-bounded privilege grants", req, revoke, list)
	return group("jit", "Just-In-Time privilege escalation", grant)
}
