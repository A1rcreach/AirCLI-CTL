package cli

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/spf13/cobra"
)

// verdictRow is one verdict as a table row.
func verdictRow(op, resource string, v api.Verdict) []string {
	allow := "deny"
	if v.Allow {
		allow = "allow"
	}
	return []string{op, resource, allow, v.ReasonCode, string(v.Effect), string(v.Confirm)}
}

// capabilitiesCmd shows what the caller may do: every operation on no
// particular resource.
func (e *env) capabilitiesCmd() *cobra.Command {
	return &cobra.Command{Use: "capabilities", Short: "what you may do: the verdict of every operation on no particular resource", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.CapabilitiesResult
			return e.call(api.OpAccessCapabilities, api.Empty{}, &r, func() {
				fmt.Fprintf(e.out, "%s (roles %s), authorization revision %d", r.Caller.Account, strings.Join(r.Caller.Roles, ","), r.AuthzRevision)
				if r.WebReadOnly {
					fmt.Fprint(e.out, ", the web is read-only")
				}
				fmt.Fprintln(e.out)
				ops := make([]string, 0, len(r.Ops))
				for op := range r.Ops {
					ops = append(ops, op)
				}
				sort.Strings(ops)
				var rows [][]string
				for _, op := range ops {
					row := verdictRow(op, "", r.Ops[op])
					rows = append(rows, append(row[:1:1], row[2:]...))
				}
				e.table("OP\tVERDICT\tREASON\tEFFECT\tCONFIRM", rows)
			})
		}}
}

// checkCmd asks for the caller's verdicts on operations, each on a
// resource (OP=RESOURCE) or on none (OP).
func (e *env) checkCmd() *cobra.Command {
	return &cobra.Command{Use: "check OP[=RESOURCE]...", Short: fmt.Sprintf("whether you may run operations on resources (at most %d)", api.AccessCheckMax),
		Args: cobra.MinimumNArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var p api.AccessCheckParams
			for _, s := range a {
				op, res, _ := strings.Cut(s, "=")
				p.Items = append(p.Items, api.AccessCheckItem{Op: op, Resource: res})
			}
			var r api.AccessCheckResult
			return e.call(api.OpAccessCheck, p, &r, func() {
				var rows [][]string
				for i, v := range r.Results {
					rows = append(rows, verdictRow(p.Items[i].Op, p.Items[i].Resource, v))
				}
				e.table("OP\tRESOURCE\tVERDICT\tREASON\tEFFECT\tCONFIRM", rows)
			})
		}}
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
				e.table("ID\tACCOUNT\tVIA\tCREATED\tLAST SEEN\tEXPIRES", rows)
			})
		}}
	list.Flags().StringVar(&user, "account", "", "another account's sessions (admin)")
	revoke := e.yesFlag(&cobra.Command{Use: "revoke ID", Short: "end a session: its token is refused from the next request on", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpIdentitySessionRevoke, api.SessionRevokeParams{ID: a[0]}, "revoke session "+a[0]+"?")
		}})
	revokeAll := e.yesFlag(&cobra.Command{Use: "revoke-all ACCOUNT", Short: "end every session of an account (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpIdentitySessionRevokeAll, api.SessionRevokeAllParams{Account: a[0]}, "revoke every session of "+a[0]+"?")
		}})
	return group("session", "login sessions of the web console and the remote CLI", list, revoke, revokeAll)
}
