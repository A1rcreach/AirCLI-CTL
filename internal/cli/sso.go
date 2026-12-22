package cli

import (
	"fmt"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/spf13/cobra"
)

func (e *env) ssoCmd() *cobra.Command {
	return group("sso", "isolated business-plane SSO accounts, sessions, keys, and OIDC clients",
		e.ssoAccountCmd(),
		e.ssoSessionCmd(),
		e.ssoKeyCmd(),
		e.ssoOIDCCmd(),
	)
}

func (e *env) ssoAccountCmd() *cobra.Command {
	var displayName, email, password string
	var fromStdin bool
	var groups []string
	create := e.yesFlag(&cobra.Command{
		Use:   "create USERNAME",
		Short: "create an isolated business SSO account",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			if err := e.confirm("cli.confirm.sso.account.create", map[string]string{"name": a[0]}); err != nil {
				return err
			}
			if password == "" {
				p, err := e.readSecret(fromStdin)
				if err != nil {
					return err
				}
				password = string(p)
			}
			var r api.SSOAccountInfo
			p := api.SSOAccountCreateParams{
				Username:    a[0],
				DisplayName: displayName,
				Email:       email,
				Password:    password,
				Groups:      groups,
			}
			return e.call(api.OpSSOAccountCreate, p, &r, func() {
				e.say("cli.status.sso.created", map[string]string{"name": r.Username, "groups": strings.Join(r.Groups, ",")})
			})
		},
	})
	create.Flags().StringVar(&displayName, "display-name", "", "display name")
	create.Flags().StringVar(&email, "email", "", "email address")
	create.Flags().StringVar(&password, "password", "", "initial password (prompted if omitted)")
	create.Flags().BoolVar(&fromStdin, "from-stdin", false, "read password from stdin")
	create.Flags().StringSliceVar(&groups, "groups", nil, "initial SSO groups")

	list := &cobra.Command{
		Use:   "list",
		Short: "list business SSO accounts",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r []api.SSOAccountInfo
			return e.call(api.OpSSOAccountList, api.Empty{}, &r, func() {
				var rows [][]string
				for _, acct := range r {
					rows = append(rows, []string{acct.Username, acct.Email, strings.Join(acct.Groups, ","), fmt.Sprint(acct.Disabled)})
				}
				e.table("cli.table.sso.account", rows)
			})
		},
	}

	del := e.yesFlag(&cobra.Command{
		Use:   "delete USERNAME",
		Short: "delete a business SSO account",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpSSOAccountDelete, api.NameParams{Name: a[0]}, "cli.confirm.sso.account.delete", map[string]string{"name": a[0]})
		},
	})

	var setGroupsList []string
	setGroups := &cobra.Command{
		Use:   "set USERNAME",
		Short: "replace groups for a business SSO account",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			p := api.SSOAccountGroupsSetParams{Username: a[0], Groups: setGroupsList}
			return e.write(api.OpSSOAccountGroupsSet, p, "cli.confirm.sso.account.groups", map[string]string{"name": a[0]})
		},
	}
	setGroups.Flags().StringSliceVar(&setGroupsList, "groups", nil, "comma-separated SSO groups")
	groupsCmd := group("groups", "manage SSO account group memberships", setGroups)

	return group("account", "business SSO user accounts", create, list, del, groupsCmd)
}

func (e *env) ssoSessionCmd() *cobra.Command {
	list := &cobra.Command{
		Use:   "list",
		Short: "list active business SSO sessions",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r []api.SSOSessionInfo
			return e.call(api.OpSSOSessionList, api.Empty{}, &r, func() {
				var rows [][]string
				for _, s := range r {
					rows = append(rows, []string{
						s.IDHash,
						s.Username,
						strings.Join(s.Groups, ","),
						time.Unix(s.ExpiresAt, 0).Format(time.RFC3339),
					})
				}
				e.table("cli.table.sso.session", rows)
			})
		},
	}
	revoke := e.yesFlag(&cobra.Command{
		Use:   "revoke ID_HASH",
		Short: "revoke a business SSO session",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpSSOSessionRevoke, api.SSOSessionRevokeParams{IDHash: a[0]}, "cli.confirm.sso.session.revoke", map[string]string{"id": a[0]})
		},
	})
	return group("session", "business SSO sessions", list, revoke)
}

func (e *env) ssoKeyCmd() *cobra.Command {
	rotate := e.yesFlag(&cobra.Command{
		Use:   "rotate",
		Short: "rotate the Ed25519 forward-auth ticket signing key",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.SSOKeyRotateResult
			if !e.yes {
				if err := e.confirm("cli.confirm.sso.key.rotate", nil); err != nil {
					return err
				}
			}
			return e.call(api.OpSSOKeyRotate, api.Empty{}, &r, func() {
				e.say("cli.status.sso.key", map[string]string{"id": r.KeyID})
			})
		},
	})
	return group("key", "forward-auth ticket signing keys", rotate)
}

func (e *env) ssoOIDCCmd() *cobra.Command {
	var signAlg, note string
	var redirects []string
	var public bool
	clientCreate := e.yesFlag(&cobra.Command{
		Use:   "create ID",
		Short: "register a business SSO OIDC relying party",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			if err := e.confirm("cli.confirm.sso.oidc.client.create", map[string]string{"id": a[0]}); err != nil {
				return err
			}
			var r api.OIDCClientCreated
			p := api.OIDCClientCreateParams{
				ID:           a[0],
				SignAlg:      signAlg,
				RedirectURIs: redirects,
				Public:       public,
				Note:         note,
			}
			return e.call(api.OpSSOOIDCClientCreate, p, &r, func() {
				e.say("cli.status.sso.client.id", map[string]string{"id": r.ID})
				if r.Secret != "" {
					e.say("cli.status.sso.client.secret", map[string]string{"secret": r.Secret})
				}
			})
		},
	})
	clientCreate.Flags().StringVar(&signAlg, "alg", "EdDSA", "ID token signing algorithm (EdDSA or RS256)")
	clientCreate.Flags().StringSliceVar(&redirects, "redirect-uri", nil, "allowed redirect URIs")
	clientCreate.Flags().BoolVar(&public, "public", false, "public PKCE client (no client_secret)")
	clientCreate.Flags().StringVar(&note, "note", "", "client note")

	clientList := &cobra.Command{
		Use:   "list",
		Short: "list business SSO OIDC clients",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r []api.OIDCClientInfo
			return e.call(api.OpSSOOIDCClientList, api.Empty{}, &r, func() {
				var rows [][]string
				for _, c := range r {
					rows = append(rows, []string{c.ID, c.SignAlg, fmt.Sprint(c.Public), strings.Join(c.RedirectURIs, ",")})
				}
				e.table("cli.table.sso.client", rows)
			})
		},
	}
	clientDel := e.yesFlag(&cobra.Command{
		Use:   "delete ID",
		Short: "delete a business SSO OIDC client",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpSSOOIDCClientDelete, api.NameParams{Name: a[0]}, "cli.confirm.sso.oidc.client.delete", map[string]string{"id": a[0]})
		},
	})
	clientGroup := group("client", "SSO OIDC clients", clientCreate, clientList, clientDel)

	var algFilter string
	keyList := &cobra.Command{
		Use:   "list",
		Short: "list SSO OIDC signing keys",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r []api.OIDCKeyInfo
			return e.call(api.OpSSOOIDCKeyList, api.OIDCKeyListParams{Alg: algFilter}, &r, func() {
				var rows [][]string
				for _, k := range r {
					rows = append(rows, []string{k.ID, k.Alg, fmt.Sprint(k.Current)})
				}
				e.table("cli.table.sso.oidc.key", rows)
			})
		},
	}
	keyList.Flags().StringVar(&algFilter, "alg", "", "filter by algorithm (EdDSA or RS256)")

	keyRotate := e.yesFlag(&cobra.Command{
		Use:   "rotate ALG",
		Short: "rotate the current SSO OIDC signing key for an algorithm",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.OIDCKeyInfo
			if !e.yes {
				if err := e.confirm("cli.confirm.sso.oidc.key.rotate", map[string]string{"alg": a[0]}); err != nil {
					return err
				}
			}
			return e.call(api.OpSSOOIDCKeyRotate, api.OIDCKeyRotateParams{Alg: a[0]}, &r, func() {
				e.say("cli.status.sso.oidc.rotated", map[string]string{"alg": r.Alg, "id": r.ID})
			})
		},
	})
	keyGroup := group("key", "SSO OIDC signing keys", keyList, keyRotate)

	return group("oidc", "business SSO OIDC provider", clientGroup, keyGroup)
}
