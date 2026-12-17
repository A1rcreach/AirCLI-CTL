package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/apiclient"
)

func (e *env) table(header string, rows [][]string) {
	w := tabwriter.NewWriter(e.out, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, header)
	for _, r := range rows {
		fmt.Fprintln(w, strings.Join(r, "\t"))
	}
	w.Flush()
}

func (e *env) whoami() *cobra.Command {
	return &cobra.Command{Use: "whoami", Short: "show caller identity and role", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.WhoamiResult
			return e.call(api.OpIdentityWhoami, api.Empty{}, &r, func() {
				host := r.Host
				if host == "" {
					host = "-"
				}
				fmt.Fprintf(e.out, "account: %s (uid %d)\nroles: %s\nhost: %s\nunread notifications: %d\n", r.Account, r.UID, roles(r.Roles), host, r.Unread)
			})
		}}
}

// passwd sets an account's password (read from the terminal without echo
// or from stdin, never an argument); ACCOUNT defaults to the caller.
func (e *env) passwd() *cobra.Command {
	var fromStdin bool
	c := &cobra.Command{Use: "passwd [ACCOUNT]", Short: "set an account password (argon2id; signs the account out everywhere)", Args: cobra.MaximumNArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			user := ""
			if len(a) == 1 {
				user = a[0]
			} else {
				var who api.WhoamiResult
				if err := e.call(api.OpIdentityWhoami, api.Empty{}, &who, func() {}); err != nil {
					return err
				}
				user = who.Account
			}
			pw, err := e.readSecret(fromStdin)
			if err != nil {
				return err
			}
			var r api.OpResult
			return e.call(api.OpIdentityPasswd, api.PasswdParams{Account: user, Password: string(pw)}, &r, func() { fmt.Fprintln(e.out, r.Message) })
		}}
	c.Flags().BoolVar(&fromStdin, "from-stdin", false, "read the password from stdin")
	return c
}

func (e *env) status() *cobra.Command {
	var watch bool
	c := &cobra.Command{Use: "status", Short: "managed services and live state", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.StatusResult
			if err := e.call(api.OpSystemStatus, api.Empty{}, &r, func() {
				e.renderServices(r.Services)
				fmt.Fprintf(e.out, "listening ports: %v (drift: airctl reconcile status)\n", r.Ports)
			}); err != nil || !watch {
				return err
			}
			return e.follow(0, 0)
		}}
	c.Flags().BoolVar(&watch, "watch", false, "then follow the event stream")
	return c
}

func (e *env) health() *cobra.Command {
	return &cobra.Command{Use: "health", Short: "structured health counters (JSON)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return e.call(api.OpSystemHealth, api.Empty{}, nil, nil) }}
}

func (e *env) printEvent(ev api.Event) {
	if e.json {
		b, _ := json.Marshal(ev)
		fmt.Fprintln(e.out, string(b))
		return
	}
	fmt.Fprintf(e.out, "%d %s %-14s %-28s %s\n", ev.Seq, time.Unix(ev.TS, 0).Format(time.RFC3339), ev.Kind, ev.Subject, ev.Data)
}

func (e *env) follow(since int64, limit int) error {
	c, err := apiclient.Dial(e.socketFor(api.OpSystemEvents))
	if err != nil {
		return err
	}
	defer c.Close()
	return c.Stream(api.OpSystemEvents, api.EventsParams{Since: since, Limit: limit, Follow: true}, func(raw json.RawMessage, more bool) error {
		var evs []api.Event
		if err := json.Unmarshal(raw, &evs); err != nil {
			return err
		}
		for _, ev := range evs {
			e.printEvent(ev)
		}
		return nil
	})
}

func (e *env) events() *cobra.Command {
	var since, before int64
	var limit int
	var follow bool
	c := &cobra.Command{Use: "events", Short: "unit state changes, drift and operation events: the newest -n, oldest first (--before SEQ for the page before; --follow shows the newest -n, default 10, then streams new ones)", Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if follow {
				if !c.Flags().Changed("limit") {
					limit = 10
				}
				return e.follow(since, limit)
			}
			var evs []api.Event
			return e.call(api.OpSystemEvents, api.EventsParams{Since: since, Before: before, Limit: limit}, &evs, func() {
				for _, ev := range evs {
					e.printEvent(ev)
				}
			})
		}}
	c.Flags().Int64Var(&since, "since", 0, "only events after this sequence number (with --follow: where the stream starts)")
	c.Flags().Int64Var(&before, "before", 0, "only events before this sequence number: the page before one whose first event is SEQ")
	c.Flags().IntVarP(&limit, "limit", "n", 100, "the newest N events (at most 1000; default 100, with --follow 10)")
	c.Flags().BoolVarP(&follow, "follow", "f", false, "stream new events")
	return c
}

func (e *env) renderUsers(us []api.UserInfo) {
	var rows [][]string
	for _, u := range us {
		state := "enabled"
		if u.Disabled {
			state = "disabled"
		}
		rows = append(rows, []string{u.Name, strconv.FormatUint(uint64(u.UID), 10), u.Kind, strconv.FormatBool(u.Managed), state, strings.Join(u.Groups, ",")})
	}
	e.table("USER\tUID\tKIND\tMANAGED\tSTATE\tGROUPS", rows)
}

func (e *env) userCmd() *cobra.Command {
	name := func(op api.Op, use, short string) *cobra.Command {
		return e.yesFlag(&cobra.Command{Use: use + " NAME", Short: short, Args: cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, a []string) error {
				return e.write(op, api.NameParams{Name: a[0]}, fmt.Sprintf("%s user %s?", use, a[0]))
			}})
	}
	var kind string
	create := e.yesFlag(&cobra.Command{Use: "create NAME", Short: "create a login user (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpHostUserCreate, api.UserCreateParams{Name: a[0], Kind: kind}, fmt.Sprintf("create %s user %s?", kind, a[0]))
		}})
	create.Flags().StringVar(&kind, "kind", "human", "human|bot|system (system: service account, no login)")
	var lp api.UserListParams
	list := &cobra.Command{Use: "list", Short: "list login users", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var us []api.UserInfo
			return e.call(api.OpHostUserList, lp, &us, func() { e.renderUsers(us) })
		}}
	list.Flags().StringVar(&lp.Kind, "kind", "", "human|bot|system")
	list.Flags().StringVar(&lp.Group, "group", "", "only members of this group")
	show := &cobra.Command{Use: "show NAME", Short: "show one user with keys", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var u api.UserInfo
			return e.call(api.OpHostUserShow, api.NameParams{Name: a[0]}, &u, func() {
				e.renderUsers([]api.UserInfo{u})
				e.renderKeys(u.Keys)
			})
		}}
	return group("host-user", "host users: the Linux login accounts airctl creates",
		create, list, show,
		name(api.OpHostUserDisable, "disable", "disable login (admin)"),
		name(api.OpHostUserEnable, "enable", "enable login (admin)"),
		name(api.OpHostUserDelete, "delete", "delete user and home (admin)"),
		group("sudo", "sudo grants",
			name(api.OpHostUserSudoGrant, "grant", "grant passwordless sudo (admin)"),
			name(api.OpHostUserSudoRevoke, "revoke", "revoke sudo (admin)")),
	)
}

func (e *env) groupCmd() *cobra.Command {
	name := func(op api.Op, use, short string) *cobra.Command {
		return e.yesFlag(&cobra.Command{Use: use + " NAME", Short: short, Args: cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, a []string) error {
				return e.write(op, api.NameParams{Name: a[0]}, fmt.Sprintf("%s group %s?", use, a[0]))
			}})
	}
	member := func(op api.Op, use, short string) *cobra.Command {
		return e.yesFlag(&cobra.Command{Use: use + " GROUP HOST_USER", Short: short, Args: cobra.ExactArgs(2),
			RunE: func(_ *cobra.Command, a []string) error {
				return e.write(op, api.GroupMemberParams{Group: a[0], User: a[1]}, fmt.Sprintf("%s %s in group %s?", use, a[1], a[0]))
			}})
	}
	list := &cobra.Command{Use: "list", Short: "list groups", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var gs []api.GroupInfo
			return e.call(api.OpGroupList, api.Empty{}, &gs, func() {
				var rows [][]string
				for _, g := range gs {
					rows = append(rows, []string{g.Name, strconv.FormatUint(uint64(g.GID), 10), strconv.FormatBool(g.Managed), strings.Join(g.Members, ",")})
				}
				e.table("GROUP\tGID\tMANAGED\tMEMBERS", rows)
			})
		}}
	return group("group", "groups",
		name(api.OpGroupCreate, "create", "create a group (admin)"),
		name(api.OpGroupDelete, "delete", "delete an airctl group (admin)"),
		group("member", "the members of an airctl group",
			member(api.OpGroupMemberAdd, "add", "add a host user to an airctl group (admin)"),
			member(api.OpGroupMemberRemove, "remove", "remove a host user from an airctl group (admin)")),
		list)
}

func (e *env) renderKeys(ks []api.SSHKeyInfo) {
	var rows [][]string
	for _, k := range ks {
		rows = append(rows, []string{k.Fingerprint, k.Type, k.Name, k.Status, strconv.FormatBool(k.Live), k.Comment})
	}
	e.table("FINGERPRINT\tTYPE\tNAME\tSTATUS\tLIVE\tCOMMENT", rows)
}

func (e *env) keyCmd() *cobra.Command {
	ref := func(op api.Op, use, short string) *cobra.Command {
		return e.yesFlag(&cobra.Command{Use: use + " USER FINGERPRINT", Short: short, Args: cobra.ExactArgs(2),
			RunE: func(_ *cobra.Command, a []string) error {
				return e.write(op, api.SSHKeyRefParams{User: a[0], Fingerprint: a[1]}, fmt.Sprintf("%s key %s of %s?", use, a[1], a[0]))
			}})
	}
	list := &cobra.Command{Use: "list [USER]", Short: "list keys (live file + airctl state)", Args: cobra.MaximumNArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			p := api.SSHKeyListParams{}
			if len(a) == 1 {
				p.User = a[0]
			}
			var ks []api.SSHKeyInfo
			return e.call(api.OpSSHKeyList, p, &ks, func() { e.renderKeys(ks) })
		}}
	var key, keyFile, kname string
	add := e.yesFlag(&cobra.Command{Use: "add USER", Short: "add one public key (self or admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			k, err := readKeyArg(key, keyFile)
			if err != nil {
				return err
			}
			return e.write(api.OpSSHKeyAdd, api.SSHKeyAddParams{User: a[0], PublicKey: k, Name: kname}, fmt.Sprintf("add key to %s?", a[0]))
		}})
	add.Flags().StringVar(&key, "key", "", "public key line")
	add.Flags().StringVar(&keyFile, "key-file", "", "file with one public key")
	add.Flags().StringVar(&kname, "name", "", "label")
	var old, rkey, rfile string
	rotate := e.yesFlag(&cobra.Command{Use: "rotate USER", Short: "add a new key, then revoke the old one (self or admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			k, err := readKeyArg(rkey, rfile)
			if err != nil {
				return err
			}
			return e.write(api.OpSSHKeyRotate, api.SSHKeyRotateParams{User: a[0], OldFingerprint: old, PublicKey: k}, fmt.Sprintf("rotate key %s of %s?", old, a[0]))
		}})
	rotate.Flags().StringVar(&old, "old", "", "fingerprint to replace")
	rotate.Flags().StringVar(&rkey, "key", "", "new public key line")
	rotate.Flags().StringVar(&rfile, "key-file", "", "file with the new public key")
	var gname string
	generate := e.yesFlag(&cobra.Command{Use: "generate USER", Short: "generate a key pair; the private key stays in root's keys directory .airctl/secrets/keys (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.SSHKeyGenerateResult
			if !e.yes {
				return usagef("sshkey generate requires --yes")
			}
			return e.call(api.OpSSHKeyGenerate, api.SSHKeyGenerateParams{User: a[0], Name: gname}, &r, func() {
				fmt.Fprintf(e.out, "fingerprint: %s\npublic key: %s\nprivate key (root only): %s\nop: %s\n", r.Fingerprint, r.PublicKey, r.PrivatePath, r.OpID)
			})
		}})
	generate.Flags().StringVar(&gname, "name", "", "label")
	prune := e.yesFlag(&cobra.Command{Use: "prune HOST_USER", Short: "delete staged private keys (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpSSHKeyPrune, api.UserParams{User: a[0]}, fmt.Sprintf("delete staged private keys of %s?", a[0]))
		}})
	return group("sshkey", "SSH keys",
		list, add,
		ref(api.OpSSHKeyDisable, "disable", "disable a key"),
		ref(api.OpSSHKeyEnable, "enable", "enable a key"),
		ref(api.OpSSHKeyRevoke, "revoke", "revoke a key"),
		rotate, generate, prune)
}

func (e *env) sshdCmd() *cobra.Command {
	show := &cobra.Command{Use: "show", Short: "effective sshd settings (allow-listed keys)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.SshdResult
			return e.call(api.OpSshdShow, api.Empty{}, &r, func() {
				var rows [][]string
				for k, v := range r.Settings {
					rows = append(rows, []string{k, v, r.Managed[k]})
				}
				sortRows(rows)
				e.table("KEY\tEFFECTIVE\tAIRCTL", rows)
			})
		}}
	set := e.yesFlag(&cobra.Command{Use: "set KEY VALUE", Short: "set an allow-listed sshd key (admin)", Args: cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpSshdSet, api.SshdSetParams{Key: a[0], Value: a[1]}, fmt.Sprintf("set sshd %s=%s?", a[0], a[1]))
		}})
	return group("sshd", "sshd configuration", show, set)
}

// gatewayCmd manages the gateway module's sites; apply makes them
// effective (render, validate, install, reload).
func (e *env) gatewayCmd() *cobra.Command {
	list := &cobra.Command{Use: "list", Short: "stored gateway sites", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.GatewaySiteListResult
			return e.call(api.OpGatewaySiteList, api.Empty{}, &r, func() {
				var rows [][]string
				for _, s := range r.Sites {
					var routes []string
					for _, rt := range s.Routes {
						routes = append(routes, rt.Path+"="+rt.Upstream)
					}
					rows = append(rows, []string{s.Name, strings.Join(s.Hosts, ","), s.Cert, strings.Join(routes, " ")})
				}
				e.table("NAME	HOSTS	CERT	ROUTES", rows)
			})
		}}
	var hosts, routes []string
	var cert string
	set := e.yesFlag(&cobra.Command{Use: "set NAME", Short: "create or replace a gateway site (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			site := api.GatewaySite{Name: a[0], Hosts: hosts, Cert: cert}
			for _, r := range routes {
				p, up, ok := strings.Cut(r, "=")
				if !ok {
					return usagef("--route %q: want PATH=UPSTREAM", r)
				}
				site.Routes = append(site.Routes, api.GatewayRoute{Path: p, Upstream: up})
			}
			return e.write(api.OpGatewaySiteSet, api.GatewaySiteSetParams{Site: site}, fmt.Sprintf("store gateway site %s?", a[0]))
		}})
	set.Flags().StringArrayVar(&hosts, "host", nil, "host name served by the site (repeatable)")
	set.Flags().StringArrayVar(&routes, "route", nil, "PATH=UPSTREAM; upstream is console, unix:/path or a loopback host:port (repeatable)")
	set.Flags().StringVar(&cert, "cert", "", "certificate name (default: the gateway's own)")
	del := e.yesFlag(&cobra.Command{Use: "delete NAME", Short: "delete a gateway site (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpGatewaySiteDelete, api.NameParams{Name: a[0]}, fmt.Sprintf("delete gateway site %s?", a[0]))
		}})
	apply := e.yesFlag(&cobra.Command{Use: "apply", Short: "place the sites' certificates, load the sites into the running gateway and health-check them (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return e.write(api.OpGatewayApply, api.Empty{}, "apply the gateway configuration and reload the gateway?")
		}})
	status := &cobra.Command{Use: "status", Short: "the gateway program's process (a child of the control service) and the placed certificates", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.GatewayStatusResult
			return e.call(api.OpGatewayStatus, api.Empty{}, &r, func() {
				fmt.Fprintf(e.out, "%s  generation %d  pid %d  restarts %d  sites %d  sandbox %s\n", r.Phase, r.Generation, r.PID, r.Restarts, r.Sites, r.Sandbox)
				if r.LastExit != "" {
					fmt.Fprintf(e.out, "last exit: %s\n", r.LastExit)
				}
				if r.RetryAt != 0 {
					fmt.Fprintf(e.out, "next start: %s\n", time.Unix(r.RetryAt, 0).Format(time.RFC3339))
				}
				for _, c := range r.Certs {
					fmt.Fprintf(e.out, "cert %s  %s  %s\n", c.Name, c.Target, c.Fingerprint)
				}
			})
		}}
	return group("gateway", "gateway module: sites, their configuration and the gateway program", group("site", "gateway sites", list, set, del), apply, status)
}

func (e *env) aptCmd() *cobra.Command {
	install := e.yesFlag(&cobra.Command{Use: "install PACKAGE", Short: "install a Debian package in a transient unit (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpAptInstall, api.AptInstallParams{Package: a[0]}, fmt.Sprintf("apt install %s?", a[0]))
		}})
	return group("apt", "packages", install)
}

// auditCmd reads both audit layers: authz is the control service's
// authorization chain, exec the host agent's execution chain.
func (e *env) auditCmd() *cobra.Command {
	return group("audit", "the two audit layers: authorization (authz) and execution (exec)", e.auditAuthzCmd(), e.auditExecCmd())
}

// auditExecCmd reads the host agent's execution audit.
func (e *env) auditExecCmd() *cobra.Command {
	var f auditFilter
	list := &cobra.Command{Use: "list", Short: "records of the host agent's execution audit, newest first (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			q, err := f.query()
			if err != nil {
				return err
			}
			var rs api.AuditExecListResult
			return e.call(api.OpAuditExecList, q, &rs, func() {
				var rows [][]string
				for _, r := range rs.Records {
					rows = append(rows, []string{strconv.FormatInt(r.Seq, 10), time.Unix(r.TS, 0).Format(time.RFC3339), r.Account, r.Op, r.Target, r.Decision, r.Outcome, r.Code})
				}
				e.table("SEQ\tTIME\tUSER\tOP\tTARGET\tDECISION\tOUTCOME\tCODE", rows)
				e.nextPage(rs.NextCursor)
			})
		}}
	f.flags(list)
	verify := &cobra.Command{Use: "verify", Short: "verify the host agent's execution audit hash chain (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.AuditVerifyResult
			err := e.call(api.OpAuditExecVerify, api.Empty{}, &r, func() {
				fmt.Fprintf(e.out, "%s (records %d, head %s)\n", r.Message, r.Records, r.Head)
			})
			if err == nil && !r.OK && !e.json {
				return fmt.Errorf("audit chain broken at seq %d", r.BadSeq)
			}
			return err
		}}
	flush := &cobra.Command{Use: "flush", Short: "send the unsent exec_log records to journald now (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.OpResult
			return e.call(api.OpAuditExecFlush, api.Empty{}, &r, func() { fmt.Fprintln(e.out, r.Message) })
		}}
	return group("exec", "the host agent's execution audit", list, verify, flush)
}

func (e *env) policyCmd() *cobra.Command {
	show := &cobra.Command{Use: "show", Short: "roles and their versions in effect (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.AccessResult
			return e.call(api.OpAccessShow, api.Empty{}, &r, func() {
				var rows [][]string
				for _, ro := range r.Roles {
					kind, version := "custom", fmt.Sprint(ro.Version)
					if ro.Builtin {
						kind = "built-in"
					}
					if ro.Version == 0 {
						version = "-"
					}
					rows = append(rows, []string{ro.Name, kind, version, ro.Note})
				}
				e.table("ROLE\tKIND\tVERSION\tNOTE", rows)
			})
		}}
	roleShow := &cobra.Command{Use: "show NAME", Short: "a role and the rules of its version in effect (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.AccessRoleResult
			return e.call(api.OpAccessRoleShow, api.NameParams{Name: a[0]}, &r, func() {
				if r.Current == nil {
					fmt.Fprintf(e.out, "%s: locked, everything (no versions)\n", r.Role.Name)
					return
				}
				v := r.Current
				fmt.Fprintf(e.out, "%s version %d (%s by %s), digest %s\n", v.Role, v.Version, v.Source, v.CreatedBy, v.Digest)
				for i, ru := range v.Rules {
					fmt.Fprintf(e.out, "  %d. %s on %s\n", i+1, strings.Join(ru.Ops, ","), selector(ru.Selector))
				}
			})
		}}
	roleHistory := &cobra.Command{Use: "history NAME", Short: "every version of a role, oldest first (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.AccessRoleHistoryResult
			return e.call(api.OpAccessRoleHistory, api.NameParams{Name: a[0]}, &r, func() {
				var rows [][]string
				for _, v := range r.Versions {
					rows = append(rows, []string{fmt.Sprint(v.Version), v.Source, v.Digest[:12], v.CreatedBy, fmt.Sprint(len(v.Rules))})
				}
				e.table("VERSION\tSOURCE\tDIGEST\tBY\tRULES", rows)
			})
		}}
	var roleNote, rulesFile string
	var expect, to int64
	var dryRun bool
	published := func(op api.Op, params api.DryRunner, prompt string) error {
		var r api.AccessRoleVersionResult
		return e.previewed(op, params, &dryRun, prompt, func(dry bool) {
			if dry {
				fmt.Fprintf(e.out, "role %s would be at version %d (digest %s)\n", r.Role, r.Version, r.Digest)
			} else {
				fmt.Fprintf(e.out, "role %s is at version %d (digest %s)\n", r.Role, r.Version, r.Digest)
			}
			e.change(r.Change, "accounts holding the role")
		}, &r)
	}
	roleCreate := e.yesFlag(&cobra.Command{Use: "create NAME", Short: "create a custom role; --rules is its version 1 (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			rules := []api.RoleRule{}
			if rulesFile != "" {
				var err error
				if rules, err = e.readRules(rulesFile); err != nil {
					return err
				}
			}
			if err := e.confirm(fmt.Sprintf("create role %s?", a[0])); err != nil {
				return err
			}
			var r api.AccessRoleVersionResult
			return e.call(api.OpAccessRoleCreate, api.AccessRoleParams{Name: a[0], Note: roleNote, Rules: rules}, &r, func() {
				fmt.Fprintf(e.out, "role %s is at version %d (digest %s)\n", r.Role, r.Version, r.Digest)
				e.change(r.Change, "")
			})
		}})
	roleCreate.Flags().StringVar(&roleNote, "note", "", "what the role is for")
	roleCreate.Flags().StringVar(&rulesFile, "rules", "", "the rules: a JSON array in FILE, or - for stdin")
	roleEdit := e.yesFlag(&cobra.Command{Use: "edit NAME --expect-version N --rules FILE|-", Short: "replace a role's rules with a new version (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			rules, err := e.readRules(rulesFile)
			if err != nil {
				return err
			}
			return published(api.OpAccessRoleEdit, &api.AccessRoleEditParams{Name: a[0], ExpectVersion: expect, Rules: rules},
				fmt.Sprintf("replace the rules of role %s (version %d) with %d rules?", a[0], expect, len(rules)))
		}})
	roleEdit.Flags().StringVar(&rulesFile, "rules", "", "the rules: a JSON array in FILE, or - for stdin")
	roleReset := e.yesFlag(&cobra.Command{Use: "reset member --expect-version N", Short: "publish the managed template of role member as its new version (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return published(api.OpAccessRoleReset, &api.AccessRoleResetParams{Name: a[0], ExpectVersion: expect},
				fmt.Sprintf("reset role %s (version %d) to its managed template?", a[0], expect))
		}})
	roleRollback := e.yesFlag(&cobra.Command{Use: "rollback NAME --to M --expect-version N", Short: "publish a copy of an earlier version as a role's new version (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return published(api.OpAccessRoleRollback, &api.AccessRoleRollbackParams{Name: a[0], To: to, ExpectVersion: expect},
				fmt.Sprintf("roll role %s back from version %d to the rules of version %d?", a[0], expect, to))
		}})
	roleRollback.Flags().Int64Var(&to, "to", 0, "the version to copy")
	for _, c := range []*cobra.Command{roleEdit, roleReset, roleRollback} {
		c.Flags().BoolVar(&dryRun, "dry-run", false, "only show what would change; write nothing")
		c.Flags().Int64Var(&expect, "expect-version", 0, "the version in effect you are changing (access role show)")
		_ = c.MarkFlagRequired("expect-version")
	}
	_ = roleEdit.MarkFlagRequired("rules")
	_ = roleRollback.MarkFlagRequired("to")
	roleDelete := e.yesFlag(&cobra.Command{Use: "delete NAME", Short: "delete a custom role and its versions; refused while an account holds it (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpAccessRoleDelete, api.NameParams{Name: a[0]}, fmt.Sprintf("delete role %s?", a[0]))
		}})
	var account string
	explain := &cobra.Command{Use: "explain OP [RESOURCE]", Short: "show how policy decides an operation", Args: cobra.RangeArgs(1, 2),
		RunE: func(_ *cobra.Command, a []string) error {
			q := api.AccessExplainParams{Account: account, Op: a[0]}
			if len(a) == 2 {
				q.Resource = a[1]
			}
			var r api.AccessExplainResult
			return e.call(api.OpAccessExplain, q, &r, func() {
				verdict := "DENY"
				if r.Decision.Allow {
					verdict = "ALLOW"
				}
				fmt.Fprintf(e.out, "%s %s %s: %s by %s (%s)\n", r.Account, r.Op, r.Resource, verdict, r.Decision.Rule, e.cat.T("reason."+r.Decision.ReasonCode, nil))
				for _, s := range r.Trace {
					fmt.Fprintln(e.out, "  -", e.text(s))
				}
			})
		}}
	explain.Flags().StringVar(&account, "account", "", "explain for another account (admin)")
	templateShow := &cobra.Command{Use: "show", Short: "the notice of role member's new managed template: what a reset adds and drops, and its decision (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.AccessTemplateResult
			return e.call(api.OpAccessTemplateShow, api.Empty{}, &r, func() {
				fmt.Fprintf(e.out, "template %s: %s", r.Digest, r.State)
				if r.DecidedBy != "" {
					fmt.Fprintf(e.out, " by %s at %s", r.DecidedBy, time.Unix(r.DecidedAt, 0).Format(time.RFC3339))
				}
				fmt.Fprintf(e.out, "\nnoticed at version %d, member is at version %d\nadds: %s\ndrops: %s\n", r.Version, r.CurrentVersion, strings.Join(r.Added, ", "), strings.Join(r.Dropped, ", "))
			})
		}}
	templateDismiss := e.yesFlag(&cobra.Command{Use: "dismiss DIGEST", Short: "ignore this managed template of role member; it keeps its version in effect (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpAccessTemplateDismiss, api.AccessTemplateDismissParams{Digest: a[0]}, "ignore this managed template of role member?")
		}})
	return group("access", "authorization: roles, their rules and your own permissions", show,
		group("role", "roles and their versions", roleShow, roleHistory, roleCreate, roleEdit, roleReset, roleRollback, roleDelete),
		group("template", "the managed template of role member", templateShow, templateDismiss), explain, e.capabilitiesCmd(), e.checkCmd())
}

// maxRules bounds a rules file.
const maxRules = 256 << 10

// readRules reads a JSON array of rules from a file or stdin ("-", which
// needs --yes: stdin carries the rules, not the answer).
func (e *env) readRules(path string) ([]api.RoleRule, error) {
	var r io.Reader
	if path == "-" {
		if !e.yes {
			return nil, usagef("--rules - needs --yes (stdin carries the rules)")
		}
		r = e.in
	} else {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	}
	b, err := io.ReadAll(io.LimitReader(r, maxRules+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxRules {
		return nil, usagef("the rules exceed %d bytes", maxRules)
	}
	rules := []api.RoleRule{}
	if err := json.Unmarshal(b, &rules); err != nil {
		return nil, usagef("rules: want a JSON array of {\"ops\": [...], \"selector\": {...}}: %v", err)
	}
	return rules, nil
}

// selector describes the services a rule covers.
func selector(s api.ServiceSelector) string {
	sel := "any service"
	if s.PlainOnly {
		sel = "plain services"
	}
	if len(s.Names) > 0 {
		sel += " named " + strings.Join(s.Names, ",")
	}
	if len(s.Homes) > 0 {
		sel += " in " + strings.Join(s.Homes, ",")
	}
	if len(s.Runtimes) > 0 {
		sel += " on " + strings.Join(s.Runtimes, ",")
	}
	return sel
}

// accountCmd administers the account store (admin).
func (e *env) accountCmd() *cobra.Command {
	list := &cobra.Command{Use: "list", Short: "list accounts (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r []api.AccountInfo
			return e.call(api.OpIdentityAccountList, api.Empty{}, &r, func() {
				var rows [][]string
				for _, a := range r {
					host, state := a.Host, "enabled"
					if host == "" {
						host = "-"
					}
					if a.Disabled {
						state = "disabled"
					}
					rows = append(rows, []string{a.Name, roles(a.Roles), host, state, fmt.Sprint(a.Password), fmt.Sprint(a.TOTP)})
				}
				e.table("ACCOUNT\tROLES\tHOST\tSTATE\tPASSWORD\tTOTP", rows)
			})
		}}
	var cp api.AccountCreateParams
	create := e.yesFlag(&cobra.Command{Use: "create NAME [--role ROLE]...", Short: "create an account (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			cp.Name = a[0]
			return e.write(api.OpIdentityAccountCreate, cp, fmt.Sprintf("create account %s with roles %s?", cp.Name, roles(cp.Roles)))
		}})
	create.Flags().StringArrayVar(&cp.Roles, "role", nil, "admin, user or a custom role (repeat for several; none = only its own resources)")
	create.Flags().StringVar(&cp.Host, "host", "", "bind a host account (its uid is this account on the local CLI)")
	create.Flags().StringVar(&cp.Note, "note", "", "who the account is for")
	named := func(use, short string, op api.Op, prompt string) *cobra.Command {
		return e.yesFlag(&cobra.Command{Use: use + " NAME", Short: short, Args: cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, a []string) error {
				return e.write(op, api.NameParams{Name: a[0]}, fmt.Sprintf(prompt, a[0]))
			}})
	}
	var dryRun bool
	assigned := func(op api.Op, p *api.AccountRoleParams, prompt, done string) error {
		var r api.AccountRoleResult
		return e.previewed(op, p, &dryRun, prompt, func(dry bool) {
			if !dry {
				fmt.Fprintf(e.out, done+"\n", r.Account, r.Role)
			}
			e.change(r.Change, "")
		}, &r)
	}
	roleAdd := e.yesFlag(&cobra.Command{Use: "add NAME ROLE", Short: "assign a role to an account (admin)", Args: cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, a []string) error {
			return assigned(api.OpIdentityAccountRoleAdd, &api.AccountRoleParams{Name: a[0], Role: a[1]}, fmt.Sprintf("give %s the role %s?", a[0], a[1]), "account %s now holds the role %s")
		}})
	roleRemove := e.yesFlag(&cobra.Command{Use: "remove NAME ROLE", Short: "take a role from an account (admin)", Args: cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, a []string) error {
			return assigned(api.OpIdentityAccountRoleRemove, &api.AccountRoleParams{Name: a[0], Role: a[1]}, fmt.Sprintf("take the role %s from %s?", a[1], a[0]), "account %s no longer holds the role %s")
		}})
	for _, c := range []*cobra.Command{roleAdd, roleRemove} {
		c.Flags().BoolVar(&dryRun, "dry-run", false, "only show what would change; write nothing")
	}
	bind := e.yesFlag(&cobra.Command{Use: "bind NAME HOST", Short: "bind a host account to an account (admin)", Args: cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpIdentityAccountBind, api.AccountBindParams{Name: a[0], Host: a[1]}, fmt.Sprintf("bind host account %s to %s?", a[1], a[0]))
		}})
	return group("account", "the account store (admin)", list, create,
		named("delete", "delete an account and end its sessions (admin)", api.OpIdentityAccountDelete, "delete account %s?"),
		named("disable", "disable an account and end its sessions (admin)", api.OpIdentityAccountDisable, "disable account %s?"),
		named("enable", "enable an account (admin)", api.OpIdentityAccountEnable, "enable account %s?"),
		group("role", "the roles of an account (admin; they combine as a union)", roleAdd, roleRemove), bind,
		named("unbind", "remove an account's host binding (admin)", api.OpIdentityAccountUnbind, "unbind the host account of %s?"))
}

// roles prints a list of roles ("-" for none).
func roles(rs []string) string {
	if len(rs) == 0 {
		return "-"
	}
	return strings.Join(rs, ",")
}

func sortRows(rows [][]string) {
	for i := 1; i < len(rows); i++ {
		for j := i; j > 0 && rows[j][0] < rows[j-1][0]; j-- {
			rows[j], rows[j-1] = rows[j-1], rows[j]
		}
	}
}

// systemCmd is the System section: airctl's configured settings (the
// host agent's and the control service's) and the control service.
func (e *env) systemCmd() *cobra.Command {
	configShow := &cobra.Command{Use: "show", Short: "the host agent's and the control service's configured settings (in force until a restart) and the internal channels' certificate generations (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.SystemConfigResult
			return e.call(api.OpSystemConfigShow, api.Empty{}, &r, func() {
				d, c := r.Agent, r.Control
				rows := [][]string{{"agent", "root", d.Root}, {"agent", "socket", d.Socket}, {"agent", "unit_dir", d.UnitDir},
					{"agent", "control_unit", d.ControlUnit}, {"agent", "control_user", d.CTLUser},
					{"control", "configured", fmt.Sprint(c.Configured)}}
				if c.Configured {
					rows = append(rows, []string{"control", "session_ttl_seconds", fmt.Sprint(c.SessionTTLSeconds)}, []string{"control", "read_only", fmt.Sprint(c.ReadOnly)},
						[]string{"control", "channel_mode", c.ChannelMode}, []string{"control", "channel_listen", c.ChannelListen}, []string{"control", "oidc_issuer", c.OIDCIssuer},
						[]string{"control", "remote_cli_listen", c.RemoteCLIListen}, []string{"control", "remote_cli_session_ttl_seconds", fmt.Sprint(c.RemoteCLISessionTTL)})
				}
				for _, l := range r.Channels {
					rows = append(rows, []string{"channel", l.Channel, fmt.Sprintf("generation %d", l.Current)})
				}
				e.table("SECTION	SETTING	VALUE", rows)
			})
		}}
	ctlRestart := e.yesFlag(&cobra.Command{Use: "restart", Short: "restart the control service: the receipt comes back first, the restart follows it (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if err := e.confirm("restart the control service?"); err != nil {
				return err
			}
			var r api.Receipt
			return e.call(api.OpSystemControlRestart, api.Empty{}, &r, func() { fmt.Fprintln(e.out, r.Message); fmt.Fprintln(e.out, "op:", r.OpID) })
		}})
	ctlRekey := e.yesFlag(&cobra.Command{Use: "rekey", Short: "rotate the control service's master key: a next key is sealed, the control service restarts, reseals every sealed record and makes the next key current (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if err := e.confirm("rotate the control service's master key (the control service restarts twice)?"); err != nil {
				return err
			}
			var r api.Receipt
			return e.call(api.OpSystemControlRekey, api.Empty{}, &r, func() { fmt.Fprintln(e.out, r.Message); fmt.Fprintln(e.out, "op:", r.OpID) })
		}})
	return group("system", "the System section: configured settings, internal channel keys, control service",
		group("config", "the configured settings (configuration files)", configShow),
		group("control", "the control service", ctlRestart, ctlRekey))
}

// totpCmd binds and removes the TOTP second factor of an account.
func (e *env) totpCmd() *cobra.Command {
	begin := &cobra.Command{Use: "begin", Short: "start binding a TOTP second factor to your own account (shows the secret once)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.TOTPBeginResult
			if err := e.confirm("start binding a second factor? The secret is shown once."); err != nil {
				return err
			}
			return e.call(api.OpIdentityTOTPBegin, api.Empty{}, &r, func() {
				fmt.Fprintf(e.out, "secret %s\n%s\nconfirm with: airctl identity totp confirm CODE\n", r.Secret, r.URI)
			})
		}}
	confirm := &cobra.Command{Use: "confirm CODE", Short: "finish binding with the first code from your authenticator", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpIdentityTOTPConfirm, api.TOTPCodeParams{Code: a[0]}, "bind the second factor?")
		}}
	var code string
	disable := &cobra.Command{Use: "disable [ACCOUNT]", Short: "remove a second factor (your own with --code; an administrator for anyone)", Args: cobra.MaximumNArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			user := ""
			if len(a) == 1 {
				user = a[0]
			} else {
				var who api.WhoamiResult
				if err := e.call(api.OpIdentityWhoami, api.Empty{}, &who, func() {}); err != nil {
					return err
				}
				user = who.Account
			}
			return e.write(api.OpIdentityTOTPDisable, api.TOTPDisableParams{Account: user, Code: code}, fmt.Sprintf("remove the second factor of %s?", user))
		}}
	disable.Flags().StringVar(&code, "code", "", "a current code (required for your own account unless you are an administrator)")
	return group("totp", "TOTP second factor of accounts", e.yesFlag(begin), e.yesFlag(confirm), e.yesFlag(disable))
}

// auditAuthzCmd reads the authorization audit: every decision of the control
// service (intent) and its result.
func (e *env) auditAuthzCmd() *cobra.Command {
	var f auditFilter
	list := &cobra.Command{Use: "list", Short: "records of the authorization audit, newest first (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			q, err := f.query()
			if err != nil {
				return err
			}
			var rs api.AuditAuthzListResult
			return e.call(api.OpAuditAuthzList, q, &rs, func() {
				var rows [][]string
				for _, r := range rs.Records {
					rows = append(rows, []string{strconv.FormatInt(r.Seq, 10), time.Unix(r.TS, 0).Format(time.RFC3339), r.Phase, r.Account, r.Via, r.Op, r.Target,
						r.Decision, r.Rule, r.Outcome, r.Code, strconv.FormatInt(r.ExecSeq, 10)})
				}
				e.table("SEQ\tTIME\tPHASE\tUSER\tVIA\tOP\tTARGET\tDECISION\tRULE\tOUTCOME\tCODE\tEXEC", rows)
				e.nextPage(rs.NextCursor)
			})
		}}
	f.flags(list)
	verify := &cobra.Command{Use: "verify", Short: "verify the authorization audit hash chain (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.AuditVerifyResult
			err := e.call(api.OpAuditAuthzVerify, api.Empty{}, &r, func() {
				fmt.Fprintf(e.out, "%s (records %d, head %s)\n", r.Message, r.Records, r.Head)
			})
			if err == nil && !r.OK && !e.json {
				return fmt.Errorf("authorization audit chain broken at seq %d", r.BadSeq)
			}
			return err
		}}
	return group("authz", "the authorization audit: the control service's decisions", list, verify)
}

// auditFilter is the filters and page of an audit list command.
type auditFilter struct {
	q            api.AuditQuery
	since, until string
}

func (f *auditFilter) flags(c *cobra.Command) {
	fl := c.Flags()
	fl.StringVar(&f.q.Kind, "kind", "", "intent or result")
	fl.StringVar(&f.q.Account, "account", "", "the account")
	fl.StringVar(&f.q.Op, "op", "", "an operation, or every operation under a prefix ending in \".\"")
	fl.StringVar(&f.q.Outcome, "outcome", "", "an intent's decision (allow, deny, invalid) or a result's outcome (ok, error)")
	fl.StringVar(&f.q.Target, "target", "", "the resource a request was about (kind:name, e.g. service:web)")
	fl.StringVar(&f.q.Via, "via", "", "the entry (web, oidc, remote-cli, ...; web also matches web:<plugin>)")
	fl.StringVar(&f.q.RequestID, "request-id", "", "one request's records")
	fl.StringVar(&f.since, "since", "", "from this time on (RFC 3339)")
	fl.StringVar(&f.until, "until", "", "before this time (RFC 3339)")
	fl.StringVar(&f.q.Cursor, "cursor", "", "the next page (the cursor the previous page printed)")
	fl.IntVarP(&f.q.Limit, "limit", "n", 50, fmt.Sprintf("records per page (at most %d)", api.AuditPageMax))
}

func (f *auditFilter) query() (api.AuditQuery, error) {
	q := f.q
	for _, t := range []struct {
		s   string
		dst *int64
	}{{f.since, &q.Since}, {f.until, &q.Until}} {
		if t.s == "" {
			continue
		}
		v, err := time.Parse(time.RFC3339, t.s)
		if err != nil {
			return q, fmt.Errorf("not an RFC 3339 time: %s", t.s)
		}
		*t.dst = v.Unix()
	}
	return q, nil
}

// nextPage tells how to read the next page of a list, when there is one.
func (e *env) nextPage(cursor string) {
	if cursor != "" {
		fmt.Fprintf(e.out, "more: --cursor %s\n", cursor)
	}
}
