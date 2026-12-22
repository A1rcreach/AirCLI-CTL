package cli

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/spf13/cobra"
)

// verdictRow is one verdict as a table row.
func (e *env) verdictRow(op, resource string, v api.Verdict) []string {
	allow := e.cat.T("cli.status.verdict.deny", nil)
	if v.Allow {
		allow = e.cat.T("cli.status.verdict.allow", nil)
	}
	return []string{op, resource, allow, v.ReasonCode, string(v.Effect), string(v.Confirm)}
}

// capabilitiesCmd shows what the caller may do: every operation on no
// particular resource.
func (e *env) capabilitiesCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "capabilities", Short: "what you may do: the verdict of every operation on no particular resource", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			node := e.accessNode(cmd)
			var r api.CapabilitiesResult
			return e.call(api.OpAccessCapabilities, api.CapabilitiesParams{NodeID: node}, &r, func() {
				line := e.cat.T("cli.status.capability.caller", map[string]string{"account": r.Caller.Account, "roles": strings.Join(r.Caller.Roles, ","), "revision": strconv.FormatInt(r.AuthzRevision, 10)})
				if r.WebReadOnly {
					line += e.cat.T("cli.status.capability.readonly", nil)
				}
				fmt.Fprintln(e.out, line)
				ops := make([]string, 0, len(r.Ops))
				for op := range r.Ops {
					ops = append(ops, op)
				}
				sort.Strings(ops)
				var rows [][]string
				for _, op := range ops {
					row := e.verdictRow(op, "", r.Ops[op])
					rows = append(rows, append(row[:1:1], row[2:]...))
				}
				e.table("cli.table.capability", rows)
			})
		}}
	cmd.Flags().String("node", "", "node the verdicts are for")
	return cmd
}

// checkCmd asks for the caller's verdicts on operations, each on a
// resource (OP=RESOURCE) or on none (OP).
func (e *env) checkCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "check OP[=RESOURCE]...", Short: fmt.Sprintf("whether you may run operations on resources (at most %d)", api.AccessCheckMax),
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, a []string) error {
			node := e.accessNode(cmd)
			raw, _ := cmd.Flags().GetString("params")
			var asked json.RawMessage
			if raw != "" {
				asked = json.RawMessage(raw)
			}
			var p api.AccessCheckParams
			for _, s := range a {
				op, res, _ := strings.Cut(s, "=")
				p.Items = append(p.Items, api.AccessCheckItem{Op: op, Resource: res, NodeID: node, Params: asked})
			}
			var r api.AccessCheckResult
			return e.call(api.OpAccessCheck, p, &r, func() {
				var rows [][]string
				for i, v := range r.Results {
					rows = append(rows, e.verdictRow(p.Items[i].Op, p.Items[i].Resource, v))
				}
				e.table("cli.table.capability.check", rows)
			})
		}}
	cmd.Flags().String("node", "", "node the checked operations would run on")
	cmd.Flags().String("params", "", "JSON params of the asked operation (service.create / service.update)")
	return cmd
}

func (e *env) accessNode(cmd *cobra.Command) string {
	node, _ := cmd.Flags().GetString("node")
	if node == "" {
		return e.node
	}
	return node
}

// sessionCmd lists and revokes login sessions.
func (e *env) sessionCmd() *cobra.Command {
	var user string
	list := &cobra.Command{Use: "list", Short: "login sessions (yours; an administrator's --account anyone's)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.SessionListResult
			return e.call(api.OpIdentitySessionList, api.SessionListParams{Account: user}, &r, func() {
				var rows [][]string
				for _, s := range r.Sessions {
					cur := ""
					if s.Current {
						cur = "*"
					}
					rows = append(rows, []string{s.ID + cur, s.Account, s.Via, time.Unix(s.CreatedAt, 0).Format(time.RFC3339),
						time.Unix(s.LastSeenAt, 0).Format(time.RFC3339), time.Unix(s.ExpiresAt, 0).Format(time.RFC3339)})
				}
				e.table("cli.table.session", rows)
			})
		}}
	list.Flags().StringVar(&user, "account", "", "another account's sessions (admin)")
	revoke := e.yesFlag(&cobra.Command{Use: "revoke ID", Short: "end a session: its token is refused from the next request on", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpIdentitySessionRevoke, api.SessionRevokeParams{ID: a[0]}, "cli.confirm.identity.session.revoke", map[string]string{"id": a[0]})
		}})
	revokeAll := e.yesFlag(&cobra.Command{Use: "revoke-all ACCOUNT", Short: "end every session of an account (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpIdentitySessionRevokeAll, api.SessionRevokeAllParams{Account: a[0]}, "cli.confirm.identity.session.revoke_all", map[string]string{"name": a[0]})
		}})
	return group("session", "login sessions of the web console and the remote CLI", list, revoke, revokeAll)
}

// tokenCmd creates, lists, and revokes scoped control-plane API tokens.
func (e *env) tokenCmd() *cobra.Command {
	var ops, nodes, services []string
	var expiresIn int
	create := e.yesFlag(&cobra.Command{
		Use:   "create NAME",
		Short: "create a scoped control-plane API token",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			if err := e.confirm("cli.confirm.identity.token.create", map[string]string{"name": a[0]}); err != nil {
				return err
			}
			var r api.APITokenCreated
			p := api.APITokenCreateParams{
				Name:      a[0],
				Ops:       ops,
				Nodes:     nodes,
				Services:  services,
				ExpiresIn: expiresIn,
			}
			return e.call(api.OpIdentityTokenCreate, p, &r, func() {
				e.say("cli.status.token.created", map[string]string{"id": r.ID, "name": r.Name, "token": r.Token})
			})
		},
	})
	create.Flags().StringSliceVar(&ops, "ops", nil, "allowed operation patterns (e.g. service.*, node.list)")
	create.Flags().StringSliceVar(&nodes, "nodes", nil, "allowed target node IDs")
	create.Flags().StringSliceVar(&services, "services", nil, "allowed service names")
	create.Flags().IntVar(&expiresIn, "expires-in", 0, "lifetime in seconds (0 = default)")

	var account string
	list := &cobra.Command{
		Use:   "list",
		Short: "list scoped API tokens",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r []api.APITokenInfo
			return e.call(api.OpIdentityTokenList, api.APITokenListParams{Account: account}, &r, func() {
				var rows [][]string
				for _, t := range r {
					exp := "-"
					if t.ExpiresAt > 0 {
						exp = time.Unix(t.ExpiresAt, 0).Format(time.RFC3339)
					}
					rows = append(rows, []string{t.ID, t.Account, t.Name, strings.Join(t.Ops, ","), exp})
				}
				e.table("cli.table.token", rows)
			})
		},
	}
	list.Flags().StringVar(&account, "account", "", "filter by account (admin)")

	revoke := e.yesFlag(&cobra.Command{
		Use:   "revoke ID",
		Short: "revoke a scoped API token",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpIdentityTokenRevoke, api.APITokenRevokeParams{ID: a[0]}, "cli.confirm.identity.token.revoke", map[string]string{"id": a[0]})
		},
	})
	return group("token", "scoped control-plane API tokens", create, list, revoke)
}
