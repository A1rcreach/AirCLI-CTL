package cli

import (
	"fmt"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/spf13/cobra"
)

// oidcCmd administers the OIDC provider: relying-party clients and the
// signing keys (admin). The protocol endpoints are served by the CTL
// service.
func (e *env) oidcCmd() *cobra.Command {
	clientList := &cobra.Command{Use: "list", Short: "list OIDC clients (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r []api.OIDCClientInfo
			return e.call(api.OpIdentityOIDCClientList, api.Empty{}, &r, func() {
				var rows [][]string
				for _, c := range r {
					kind, acct := "confidential", c.Account
					if c.Public {
						kind = "public"
					}
					if acct == "" {
						acct = "-"
					}
					rows = append(rows, []string{c.ID, kind, acct, strings.Join(c.RedirectURIs, ",")})
				}
				e.table("CLIENT\tTYPE\tACCOUNT\tREDIRECT URIS", rows)
			})
		}}
	var cp api.OIDCClientCreateParams
	clientCreate := e.yesFlag(&cobra.Command{Use: "create ID", Short: "register an OIDC client (admin; a confidential client's secret is shown once)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			cp.ID = a[0]
			if err := e.confirm(fmt.Sprintf("register OIDC client %s?", cp.ID)); err != nil {
				return err
			}
			var r api.OIDCClientCreated
			return e.call(api.OpIdentityOIDCClientCreate, cp, &r, func() {
				fmt.Fprintln(e.out, "client:", r.ID)
				if r.Secret != "" {
					fmt.Fprintln(e.out, "secret (shown once):", r.Secret)
				}
			})
		}})
	clientCreate.Flags().StringSliceVar(&cp.RedirectURIs, "redirect-uri", nil, "allowed redirect URI (repeatable)")
	clientCreate.Flags().StringVar(&cp.Account, "account", "", "account a client_credentials token acts as")
	clientCreate.Flags().BoolVar(&cp.Public, "public", false, "public client: no secret, authorization code with PKCE only")
	clientCreate.Flags().StringVar(&cp.Note, "note", "", "what the client is")
	clientDelete := e.yesFlag(&cobra.Command{Use: "delete ID", Short: "delete an OIDC client; its tokens are refused at once (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpIdentityOIDCClientDelete, api.NameParams{Name: a[0]}, fmt.Sprintf("delete OIDC client %s?", a[0]))
		}})
	keyList := &cobra.Command{Use: "list", Short: "list the signing keys (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r []api.OIDCKeyInfo
			return e.call(api.OpIdentityOIDCKeyList, api.Empty{}, &r, func() {
				var rows [][]string
				for _, k := range r {
					state := "current"
					if !k.Current {
						state = "retiring at " + time.Unix(k.RetireAt, 0).UTC().Format(time.RFC3339)
					}
					rows = append(rows, []string{k.ID, state, time.Unix(k.CreatedAt, 0).UTC().Format(time.RFC3339)})
				}
				e.table("KEY\tSTATE\tCREATED", rows)
			})
		}}
	keyRotate := e.yesFlag(&cobra.Command{Use: "rotate", Short: "make a new signing key current; the old one verifies until its tokens expire (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if err := e.confirm("rotate the OIDC signing key?"); err != nil {
				return err
			}
			var r api.OIDCKeyInfo
			return e.call(api.OpIdentityOIDCKeyRotate, api.Empty{}, &r, func() { fmt.Fprintln(e.out, "current key:", r.ID) })
		}})
	return group("oidc", "the OIDC provider (admin)",
		group("client", "OIDC clients (admin)", clientList, clientCreate, clientDelete),
		group("key", "OIDC signing keys (admin)", keyList, keyRotate))
}
