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
)

func (e *env) table(key string, rows [][]string) {
	w := tabwriter.NewWriter(e.out, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, e.cat.T(key, nil))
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
				e.say("cli.status.whoami", map[string]string{"account": r.Account, "uid": strconv.FormatUint(uint64(r.UID), 10), "roles": roles(r.Roles), "host": host, "unread": strconv.FormatInt(r.Unread, 10)})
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
			return e.call(api.OpIdentityPasswd, api.PasswdParams{Account: user, Password: string(pw)}, &r, func() { fmt.Fprintln(e.out, e.text(r.Text)) })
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
				e.say("cli.status.ports", map[string]string{"ports": fmt.Sprint(r.Ports)})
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
	c, env, err := e.connect(api.OpSystemEvents, true)
	if err != nil {
		return err
	}
	defer c.Close()
	return c.StreamAs(env, api.OpSystemEvents, api.EventsParams{Since: since, Limit: limit, Follow: true}, func(raw json.RawMessage, more bool) error {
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
		rows = append(rows, []string{u.Name, strconv.FormatUint(uint64(u.UID), 10), u.Kind, strconv.FormatBool(u.Manageable), state, strings.Join(u.Groups, ",")})
	}
	e.table("cli.table.user", rows)
}

func (e *env) userCmd() *cobra.Command {
	name := func(op api.Op, use, short, confirm string) *cobra.Command {
		return e.yesFlag(&cobra.Command{Use: use + " NAME", Short: short, Args: cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, a []string) error {
				return e.write(op, api.NameParams{Name: a[0]}, confirm, map[string]string{"name": a[0]})
			}})
	}
	var kind string
	create := e.yesFlag(&cobra.Command{Use: "create NAME", Short: "create a login user (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpHostUserCreate, api.UserCreateParams{Name: a[0], Kind: kind}, "cli.confirm.host.user.create", map[string]string{"kind": kind, "name": a[0]})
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
		name(api.OpHostUserDisable, "disable", "disable login (admin)", "cli.confirm.host.user.disable"),
		name(api.OpHostUserEnable, "enable", "enable login (admin)", "cli.confirm.host.user.enable"),
		name(api.OpHostUserDelete, "delete", "delete user and home (admin)", "cli.confirm.host.user.delete"),
		group("sudo", "sudo grants",
			name(api.OpHostUserSudoGrant, "grant", "grant passwordless sudo (admin)", "cli.confirm.host.user.sudo.grant"),
			name(api.OpHostUserSudoRevoke, "revoke", "revoke sudo (admin)", "cli.confirm.host.user.sudo.revoke")),
	)
}

func (e *env) groupCmd() *cobra.Command {
	name := func(op api.Op, use, short, confirm string) *cobra.Command {
		return e.yesFlag(&cobra.Command{Use: use + " NAME", Short: short, Args: cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, a []string) error {
				return e.write(op, api.NameParams{Name: a[0]}, confirm, map[string]string{"name": a[0]})
			}})
	}
	member := func(op api.Op, use, short, confirm string) *cobra.Command {
		return e.yesFlag(&cobra.Command{Use: use + " GROUP HOST_USER", Short: short, Args: cobra.ExactArgs(2),
			RunE: func(_ *cobra.Command, a []string) error {
				return e.write(op, api.GroupMemberParams{Group: a[0], User: a[1]}, confirm, map[string]string{"group": a[0], "user": a[1]})
			}})
	}
	list := &cobra.Command{Use: "list", Short: "list groups", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var gs []api.GroupInfo
			return e.call(api.OpGroupList, api.Empty{}, &gs, func() {
				var rows [][]string
				for _, g := range gs {
					rows = append(rows, []string{g.Name, strconv.FormatUint(uint64(g.GID), 10), strconv.FormatBool(g.Manageable), strings.Join(g.Members, ",")})
				}
				e.table("cli.table.group", rows)
			})
		}}
	return group("group", "groups",
		name(api.OpGroupCreate, "create", "create a group (admin)", "cli.confirm.group.create"),
		name(api.OpGroupDelete, "delete", "delete an airctl group (admin)", "cli.confirm.group.delete"),
		group("member", "the members of an airctl group",
			member(api.OpGroupMemberAdd, "add", "add a host user to an airctl group (admin)", "cli.confirm.group.member.add"),
			member(api.OpGroupMemberRemove, "remove", "remove a host user from an airctl group (admin)", "cli.confirm.group.member.remove")),
		list)
}

func (e *env) renderKeys(ks []api.SSHKeyInfo) {
	var rows [][]string
	for _, k := range ks {
		rows = append(rows, []string{k.Fingerprint, k.Type, k.Name, k.Status, strconv.FormatBool(k.Live), k.Comment})
	}
	e.table("cli.table.sshkey", rows)
}

func (e *env) keyCmd() *cobra.Command {
	ref := func(op api.Op, use, short, confirm string) *cobra.Command {
		return e.yesFlag(&cobra.Command{Use: use + " USER FINGERPRINT", Short: short, Args: cobra.ExactArgs(2),
			RunE: func(_ *cobra.Command, a []string) error {
				return e.write(op, api.SSHKeyRefParams{User: a[0], Fingerprint: a[1]}, confirm, map[string]string{"user": a[0], "fingerprint": a[1]})
			}})
	}
	list := &cobra.Command{Use: "list USER", Short: "list keys (live file + airctl state)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var ks []api.SSHKeyInfo
			return e.call(api.OpSSHKeyList, api.SSHKeyListParams{User: a[0]}, &ks, func() { e.renderKeys(ks) })
		}}
	var key, keyFile, kname string
	add := e.yesFlag(&cobra.Command{Use: "add USER", Short: "add one public key (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			k, err := readKeyArg(key, keyFile)
			if err != nil {
				return err
			}
			return e.write(api.OpSSHKeyAdd, api.SSHKeyAddParams{User: a[0], PublicKey: k, Name: kname}, "cli.confirm.sshkey.add", map[string]string{"user": a[0]})
		}})
	add.Flags().StringVar(&key, "key", "", "public key line")
	add.Flags().StringVar(&keyFile, "key-file", "", "file with one public key")
	add.Flags().StringVar(&kname, "name", "", "label")
	var old, rkey, rfile string
	rotate := e.yesFlag(&cobra.Command{Use: "rotate USER", Short: "add a new key, then revoke the old one (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			k, err := readKeyArg(rkey, rfile)
			if err != nil {
				return err
			}
			return e.write(api.OpSSHKeyRotate, api.SSHKeyRotateParams{User: a[0], OldFingerprint: old, PublicKey: k}, "cli.confirm.sshkey.rotate", map[string]string{"fingerprint": old, "user": a[0]})
		}})
	rotate.Flags().StringVar(&old, "old", "", "fingerprint to replace")
	rotate.Flags().StringVar(&rkey, "key", "", "new public key line")
	rotate.Flags().StringVar(&rfile, "key-file", "", "file with the new public key")
	var gname string
	generate := e.yesFlag(&cobra.Command{Use: "generate USER", Short: "generate a key pair; the private key stays in root's keys directory .airctl/secrets/keys (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.SSHKeyGenerateResult
			if !e.yes {
				return usagek("cli.usage.sshkey_yes", nil)
			}
			return e.call(api.OpSSHKeyGenerate, api.SSHKeyGenerateParams{User: a[0], Name: gname}, &r, func() {
				e.say("cli.status.key.generated", map[string]string{"fingerprint": r.Fingerprint, "key": r.PublicKey, "path": r.PrivatePath, "op": r.OpID})
			})
		}})
	generate.Flags().StringVar(&gname, "name", "", "label")
	prune := e.yesFlag(&cobra.Command{Use: "prune HOST_USER", Short: "delete staged private keys (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpSSHKeyPrune, api.UserParams{User: a[0]}, "cli.confirm.sshkey.prune", map[string]string{"user": a[0]})
		}})
	return group("sshkey", "SSH keys",
		list, add,
		ref(api.OpSSHKeyDisable, "disable", "disable a key", "cli.confirm.sshkey.disable"),
		ref(api.OpSSHKeyEnable, "enable", "enable a key", "cli.confirm.sshkey.enable"),
		ref(api.OpSSHKeyRevoke, "revoke", "revoke a key", "cli.confirm.sshkey.revoke"),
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
				e.table("cli.table.sshd", rows)
			})
		}}
	set := e.yesFlag(&cobra.Command{Use: "set KEY VALUE", Short: "set an allow-listed sshd key (admin)", Args: cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpSshdSet, api.SshdSetParams{Key: a[0], Value: a[1]}, "cli.confirm.sshd.set", map[string]string{"key": a[0], "value": a[1]})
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
				e.table("cli.table.gateway.site", rows)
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
					return usagek("cli.usage.route", map[string]string{"value": r})
				}
				site.Routes = append(site.Routes, api.GatewayRoute{Path: p, Upstream: up})
			}
			return e.write(api.OpGatewaySiteSet, api.GatewaySiteSetParams{Site: site}, "cli.confirm.gateway.site.set", map[string]string{"name": a[0]})
		}})
	set.Flags().StringArrayVar(&hosts, "host", nil, "host name served by the site (repeatable)")
	set.Flags().StringArrayVar(&routes, "route", nil, "PATH=UPSTREAM; upstream is console, unix:/path or a loopback host:port (repeatable)")
	set.Flags().StringVar(&cert, "cert", "", "certificate name (default: the gateway's own)")
	del := e.yesFlag(&cobra.Command{Use: "delete NAME", Short: "delete a gateway site (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpGatewaySiteDelete, api.NameParams{Name: a[0]}, "cli.confirm.gateway.site.delete", map[string]string{"name": a[0]})
		}})
	apply := e.yesFlag(&cobra.Command{Use: "apply", Short: "place the sites' certificates, load the sites into the running gateway and health-check them (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return e.write(api.OpGatewayApply, api.Empty{}, "cli.confirm.gateway.apply", nil)
		}})
	status := &cobra.Command{Use: "status", Short: "the gateway program's process (a child of the control service) and the placed certificates", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.GatewayStatusResult
			return e.call(api.OpGatewayStatus, api.Empty{}, &r, func() {
				e.say("cli.status.gateway", map[string]string{"phase": r.Phase, "generation": strconv.FormatUint(r.Generation, 10), "pid": strconv.Itoa(r.PID), "restarts": strconv.Itoa(r.Restarts), "sites": strconv.Itoa(r.Sites), "sandbox": r.Sandbox})
				if r.LastExit != "" {
					e.say("cli.status.gateway.exit", map[string]string{"exit": r.LastExit})
				}
				if r.RetryAt != 0 {
					e.say("cli.status.gateway.retry", map[string]string{"at": time.Unix(r.RetryAt, 0).Format(time.RFC3339)})
				}
				for _, c := range r.Certs {
					e.say("cli.status.gateway.cert", map[string]string{"name": c.Name, "target": c.Target, "fingerprint": c.Fingerprint})
				}
			})
		}}
	var gwHistBefore, gwHistLimit int
	gwHistory := &cobra.Command{Use: "history", Short: "recorded immutable applied gateway revisions", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.ConfigHistoryResult
			return e.call(api.OpGatewayHistory, api.GatewayHistoryParams{BeforeRevision: gwHistBefore, Limit: gwHistLimit}, &r, func() {
				e.printConfigHistory(r)
			})
		}}
	gwHistory.Flags().IntVar(&gwHistBefore, "before-revision", 0, "cursor: list revisions strictly older than this")
	gwHistory.Flags().IntVar(&gwHistLimit, "limit", 0, "maximum revisions to return")

	gwShow := &cobra.Command{Use: "show [REVISION]", Short: "canonical text of one gateway revision (default: newest)", Args: cobra.MaximumNArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			p := api.GatewayShowParams{}
			if len(a) == 1 {
				n, err := strconv.Atoi(a[0])
				if err != nil || n < 1 {
					return usagek("cli.usage.compose_version", map[string]string{"value": a[0]})
				}
				p.Revision = n
			}
			var r api.ConfigVersionResult
			return e.call(api.OpGatewayShow, p, &r, func() {
				e.say("cli.status.compose.version", map[string]string{"version": strconv.Itoa(r.Revision), "path": "gateway", "source": r.Source, "author": r.Author, "text": r.Text})
			})
		}}

	var gwPrevRb int
	gwPreview := &cobra.Command{Use: "preview", Short: "dry-run diff plan for staged gateway sites", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.ConfigDiffPlan
			return e.call(api.OpGatewayPreview, api.GatewayPreviewParams{RollbackRevision: gwPrevRb}, &r, func() {
				e.printConfigDiffPlan(r)
			})
		}}
	gwPreview.Flags().IntVar(&gwPrevRb, "rollback-revision", 0, "preview rollback to a historical revision")

	var gwRbTarget, gwRbExpect int
	var gwRbSHA, gwRbNote string
	gwRollback := e.yesFlag(&cobra.Command{Use: "rollback", Short: "restore a historical gateway revision with optimistic locking (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return e.write(api.OpGatewayRollback, api.GatewayRollbackParams{
				TargetRevision: gwRbTarget, ExpectRevision: gwRbExpect, ExpectSHA256: gwRbSHA, Note: gwRbNote,
			}, "cli.confirm.gateway.apply", nil)
		}})
	gwRollback.Flags().IntVar(&gwRbTarget, "target-revision", 0, "historical revision to restore")
	gwRollback.Flags().IntVar(&gwRbExpect, "expect-revision", 0, "expected current gateway revision")
	gwRollback.Flags().StringVar(&gwRbSHA, "expect-sha256", "", "optional sha256 digest of expected current revision")
	gwRollback.Flags().StringVar(&gwRbNote, "note", "", "audit note for this rollback")
	_ = gwRollback.MarkFlagRequired("target-revision")

	return group("gateway", "gateway module: sites, their configuration and the gateway program", group("site", "gateway sites", list, set, del), apply, status, gwHistory, gwShow, gwPreview, gwRollback)
}

func (e *env) aptCmd() *cobra.Command {
	install := e.yesFlag(&cobra.Command{Use: "install PACKAGE", Short: "install a Debian package in a transient unit (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpAptInstall, api.AptInstallParams{Package: a[0]}, "cli.confirm.apt.install", map[string]string{"package": a[0]})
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
				e.table("cli.table.audit.exec", rows)
				e.nextPage(rs.NextCursor)
			})
		}}
	f.flags(list)
	verify := &cobra.Command{Use: "verify", Short: "verify the host agent's execution audit hash chain (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.AuditVerifyResult
			err := e.call(api.OpAuditExecVerify, api.Empty{}, &r, func() {
				e.say("cli.status.audit.verify", map[string]string{"text": e.text(r.Text), "records": strconv.FormatInt(r.Records, 10), "head": r.Head})
			})
			if err == nil && !r.OK && !e.json {
				return usagek("cli.usage.audit_broken", map[string]string{"seq": strconv.FormatInt(r.BadSeq, 10)})
			}
			return err
		}}
	flush := &cobra.Command{Use: "flush", Short: "send the unsent exec_log records to journald now (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.OpResult
			return e.call(api.OpAuditExecFlush, api.Empty{}, &r, func() { fmt.Fprintln(e.out, e.text(r.Text)) })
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
				e.table("cli.table.role", rows)
			})
		}}
	roleShow := &cobra.Command{Use: "show NAME", Short: "a role and the rules of its version in effect (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.AccessRoleResult
			return e.call(api.OpAccessRoleShow, api.NameParams{Name: a[0]}, &r, func() {
				if r.Current == nil {
					e.say("cli.status.role.locked", map[string]string{"name": r.Role.Name})
					return
				}
				v := r.Current
				e.say("cli.status.role.version", map[string]string{"role": v.Role, "version": strconv.FormatInt(v.Version, 10), "source": v.Source, "by": v.CreatedBy, "digest": v.Digest})
				for i, ru := range v.Rules {
					e.say("cli.status.role.rule", map[string]string{"n": strconv.Itoa(i + 1), "effect": ru.Effect, "ops": strings.Join(ru.Ops, ","), "selector": whenText(ru.When)})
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
				e.table("cli.table.role.history", rows)
			})
		}}
	var roleNote, rulesFile string
	var expect, to int64
	var dryRun bool
	published := func(op api.Op, params api.DryRunner, key string, args map[string]string) error {
		var r api.AccessRoleVersionResult
		return e.previewed(op, params, &dryRun, key, args, func(dry bool) {
			if dry {
				e.say("cli.status.role.would", map[string]string{"role": r.Role, "version": strconv.FormatInt(r.Version, 10), "digest": r.Digest})
			} else {
				e.say("cli.status.role.at", map[string]string{"role": r.Role, "version": strconv.FormatInt(r.Version, 10), "digest": r.Digest})
			}
			e.change(r.Change, e.cat.T("cli.status.change.accounts.holding", nil))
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
			if err := e.confirm("cli.confirm.access.role.create", map[string]string{"name": a[0]}); err != nil {
				return err
			}
			var r api.AccessRoleVersionResult
			return e.call(api.OpAccessRoleCreate, api.AccessRoleParams{Name: a[0], Note: roleNote, Rules: rules}, &r, func() {
				e.say("cli.status.role.at", map[string]string{"role": r.Role, "version": strconv.FormatInt(r.Version, 10), "digest": r.Digest})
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
				"cli.confirm.access.role.edit", map[string]string{"name": a[0], "version": strconv.FormatInt(expect, 10), "n": strconv.Itoa(len(rules))})
		}})
	roleEdit.Flags().StringVar(&rulesFile, "rules", "", "the rules: a JSON array in FILE, or - for stdin")
	roleReset := e.yesFlag(&cobra.Command{Use: "reset member --expect-version N", Short: "publish the managed template of role member as its new version (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return published(api.OpAccessRoleReset, &api.AccessRoleResetParams{Name: a[0], ExpectVersion: expect},
				"cli.confirm.access.role.reset", map[string]string{"name": a[0], "version": strconv.FormatInt(expect, 10)})
		}})
	roleRollback := e.yesFlag(&cobra.Command{Use: "rollback NAME --to M --expect-version N", Short: "publish a copy of an earlier version as a role's new version (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return published(api.OpAccessRoleRollback, &api.AccessRoleRollbackParams{Name: a[0], To: to, ExpectVersion: expect},
				"cli.confirm.access.role.rollback", map[string]string{"name": a[0], "version": strconv.FormatInt(expect, 10), "to": strconv.FormatInt(to, 10)})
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
			return e.write(api.OpAccessRoleDelete, api.NameParams{Name: a[0]}, "cli.confirm.access.role.delete", map[string]string{"name": a[0]})
		}})
	var account string
	explain := &cobra.Command{Use: "explain OP [RESOURCE]", Short: "show how policy decides an operation", Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, a []string) error {
			node := e.accessNode(cmd)
			q := api.AccessExplainParams{Account: account, Op: a[0], NodeID: node}
			if len(a) == 2 {
				q.Resource = a[1]
			}
			if raw, _ := cmd.Flags().GetString("params"); raw != "" {
				q.Params = json.RawMessage(raw)
			}
			var r api.AccessExplainResult
			return e.call(api.OpAccessExplain, q, &r, func() {
				verdict := e.cat.T("cli.status.verdict.deny.upper", nil)
				if r.Decision.Allow {
					verdict = e.cat.T("cli.status.verdict.allow.upper", nil)
				}
				e.say("cli.status.explain", map[string]string{"account": r.Account, "op": r.Op, "resource": r.Resource, "verdict": verdict, "rule": r.Decision.Rule, "reason": e.cat.T("reason."+r.Decision.ReasonCode, nil)})
				for _, s := range r.Trace {
					fmt.Fprintln(e.out, "  -", e.text(s))
				}
			})
		}}
	explain.Flags().StringVar(&account, "account", "", "explain for another account (admin)")
	explain.Flags().String("node", "", "node the operation would run on")
	explain.Flags().String("params", "", "JSON params of the asked operation (service.create / service.update)")
	templateShow := &cobra.Command{Use: "show", Short: "the notice of role member's new managed template: what a reset adds and drops, and its decision (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.AccessTemplateResult
			return e.call(api.OpAccessTemplateShow, api.Empty{}, &r, func() {
				line := e.cat.T("cli.status.template", map[string]string{"digest": r.Digest, "state": r.State})
				if r.DecidedBy != "" {
					line += e.cat.T("cli.status.template.by", map[string]string{"by": r.DecidedBy, "at": time.Unix(r.DecidedAt, 0).Format(time.RFC3339)})
				}
				fmt.Fprintln(e.out, line)
				e.say("cli.status.template.versions", map[string]string{"version": strconv.FormatInt(r.Version, 10), "current": strconv.FormatInt(r.CurrentVersion, 10), "added": strings.Join(r.Added, ", "), "dropped": strings.Join(r.Dropped, ", ")})
			})
		}}
	templateDismiss := e.yesFlag(&cobra.Command{Use: "dismiss DIGEST", Short: "ignore this managed template of role member; it keeps its version in effect (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpAccessTemplateDismiss, api.AccessTemplateDismissParams{Digest: a[0]}, "cli.confirm.access.template.dismiss", nil)
		}})
	var grantAccount, grantSource, grantRole, grantRules string
	var notBefore, notAfter int64
	var grantDry bool
	grantCreate := e.yesFlag(&cobra.Command{Use: "create", Short: "give an account a role, direct, or temporary grant (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var rules []api.RoleRule
			if grantSource != "role" {
				if grantRules == "" {
					return usagek("cli.usage.grant_rules", map[string]string{"source": grantSource})
				}
				var err error
				if rules, err = e.readRules(grantRules); err != nil {
					return err
				}
			} else if grantRole == "" {
				return usagek("cli.usage.grant_role", nil)
			}
			params := api.AccessGrantCreateParams{Account: grantAccount, Source: grantSource, Role: grantRole, Rules: rules, NotBefore: notBefore, NotAfter: notAfter, DryRun: grantDry}
			var r api.AccessGrantResult
			return e.previewed(api.OpAccessGrantCreate, &params, &grantDry, "cli.confirm.access.grant.create", nil, func(dry bool) {
				e.say("cli.status.grant", map[string]string{"id": r.Grant.ID, "source": r.Grant.Source, "account": r.Grant.Account})
			}, &r)
		}})
	grantCreate.Flags().StringVar(&grantAccount, "account", "", "the account that receives the grant")
	grantCreate.Flags().StringVar(&grantSource, "source", "direct", "role, direct, or temporary")
	grantCreate.Flags().StringVar(&grantRole, "role", "", "role name (required when --source role)")
	grantCreate.Flags().StringVar(&grantRules, "rules", "", "the rules: a JSON array in FILE, or - for stdin")
	grantCreate.Flags().Int64Var(&notBefore, "not-before", 0, "unix time the grant starts (0 = now)")
	grantCreate.Flags().Int64Var(&notAfter, "not-after", 0, "unix time the grant ends (required for temporary)")
	grantCreate.Flags().BoolVar(&grantDry, "dry-run", false, "only show what would change; write nothing")
	_ = grantCreate.MarkFlagRequired("account")
	var listAccount string
	grantList := &cobra.Command{Use: "list", Short: "grants of every account, or of one account (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.AccessGrantListResult
			return e.call(api.OpAccessGrantList, api.AccessGrantListParams{Account: listAccount}, &r, func() {
				var rows [][]string
				for _, g := range r.Grants {
					rows = append(rows, []string{g.ID, g.Account, g.Source, g.Role, fmt.Sprint(g.NotBefore), fmt.Sprint(g.NotAfter)})
				}
				e.table("cli.table.grant", rows)
			})
		}}
	grantList.Flags().StringVar(&listAccount, "account", "", "only this account")
	var revokeDry bool
	grantRevoke := e.yesFlag(&cobra.Command{Use: "revoke ID", Short: "revoke a grant (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			params := api.AccessGrantRevokeParams{ID: a[0], DryRun: revokeDry}
			var r api.AccessGrantResult
			return e.previewed(api.OpAccessGrantRevoke, &params, &revokeDry, "cli.confirm.access.grant.revoke", map[string]string{"id": a[0]}, func(dry bool) {
				e.say("cli.status.grant.revoked", map[string]string{"id": r.Grant.ID})
			}, &r)
		}})
	grantRevoke.Flags().BoolVar(&revokeDry, "dry-run", false, "only show what would change; write nothing")
	return group("access", "authorization: roles, grants and your own permissions", show,
		group("role", "roles and their versions", roleShow, roleHistory, roleCreate, roleEdit, roleReset, roleRollback, roleDelete),
		group("grant", "direct and temporary grants", grantCreate, grantList, grantRevoke),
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
			return nil, usagek("cli.usage.rules_yes", nil)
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
		return nil, usagek("cli.usage.rules_size", map[string]string{"max": strconv.Itoa(maxRules)})
	}
	rules := []api.RoleRule{}
	if err := json.Unmarshal(b, &rules); err != nil {
		return nil, usagek("cli.usage.rules_json", nil)
	}
	return rules, nil
}

func (e *env) identityGroupCmd() *cobra.Command {
	list := &cobra.Command{Use: "list", Short: "list identity groups (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r []api.IdentityGroupInfo
			return e.call(api.OpIdentityGroupList, api.Empty{}, &r, func() {
				var rows [][]string
				for _, g := range r {
					rows = append(rows, []string{g.Name, strings.Join(g.Members, ","), g.Note})
				}
				e.table("cli.table.identity.group", rows)
			})
		}}
	var note string
	create := e.yesFlag(&cobra.Command{Use: "create NAME", Short: "create an identity group (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpIdentityGroupCreate, api.IdentityGroupCreateParams{Name: a[0], Note: note}, "cli.confirm.identity.group.create", map[string]string{"name": a[0]})
		}})
	create.Flags().StringVar(&note, "note", "", "what the group is for")
	del := e.yesFlag(&cobra.Command{Use: "delete NAME", Short: "delete an identity group (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpIdentityGroupDelete, api.NameParams{Name: a[0]}, "cli.confirm.identity.group.delete", map[string]string{"name": a[0]})
		}})
	add := e.yesFlag(&cobra.Command{Use: "add GROUP ACCOUNT", Short: "add an account to an identity group (admin)", Args: cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpIdentityGroupMemberAdd, api.IdentityGroupMemberParams{Group: a[0], Account: a[1]}, "cli.confirm.identity.group.member.add", map[string]string{"account": a[1], "group": a[0]})
		}})
	remove := e.yesFlag(&cobra.Command{Use: "remove GROUP ACCOUNT", Short: "remove an account from an identity group (admin)", Args: cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpIdentityGroupMemberRemove, api.IdentityGroupMemberParams{Group: a[0], Account: a[1]}, "cli.confirm.identity.group.member.remove", map[string]string{"account": a[1], "group": a[0]})
		}})
	return group("group", "identity groups of accounts (admin)", list, create, del,
		group("member", "the accounts of an identity group (admin)", add, remove))
}

func (e *env) accountAttrCmd() *cobra.Command {
	list := &cobra.Command{Use: "list NAME", Short: "list the attributes of an account (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r []api.AccountAttr
			return e.call(api.OpIdentityAccountAttrList, api.AccountAttrListParams{Name: a[0]}, &r, func() {
				var rows [][]string
				for _, x := range r {
					rows = append(rows, []string{x.Key, x.Text})
				}
				e.table("cli.table.account.attr", rows)
			})
		}}
	var value string
	set := e.yesFlag(&cobra.Command{Use: "set NAME KEY", Short: "set an attribute of an account (admin)", Args: cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpIdentityAccountAttrSet, api.AccountAttrSetParams{Name: a[0], Key: a[1], Value: value}, "cli.confirm.identity.account.attr.set", map[string]string{"key": a[1], "name": a[0]})
		}})
	set.Flags().StringVar(&value, "value", "", "the attribute value")
	_ = set.MarkFlagRequired("value")
	return group("attr", "identity attributes of an account (admin)", list, set)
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
				e.table("cli.table.account", rows)
			})
		}}
	var cp api.AccountCreateParams
	create := e.yesFlag(&cobra.Command{Use: "create NAME", Short: "create an account (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			cp.Name = a[0]
			return e.write(api.OpIdentityAccountCreate, cp, "cli.confirm.identity.account.create", map[string]string{"name": cp.Name})
		}})
	create.Flags().StringVar(&cp.Note, "note", "", "who the account is for")
	named := func(use, short string, op api.Op, confirm string) *cobra.Command {
		return e.yesFlag(&cobra.Command{Use: use + " NAME", Short: short, Args: cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, a []string) error {
				return e.write(op, api.NameParams{Name: a[0]}, confirm, map[string]string{"name": a[0]})
			}})
	}
	bind := e.yesFlag(&cobra.Command{Use: "bind NAME HOST", Short: "bind a host account to an account (admin)", Args: cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpIdentityAccountBind, api.AccountBindParams{Name: a[0], Host: a[1]}, "cli.confirm.identity.account.bind", map[string]string{"host": a[1], "name": a[0]})
		}})
	return group("account", "the account store (admin)", list, create,
		named("delete", "delete an account and end its sessions (admin)", api.OpIdentityAccountDelete, "cli.confirm.identity.account.delete"),
		named("disable", "disable an account and end its sessions (admin)", api.OpIdentityAccountDisable, "cli.confirm.identity.account.disable"),
		named("enable", "enable an account (admin)", api.OpIdentityAccountEnable, "cli.confirm.identity.account.enable"),
		bind,
		named("unbind", "remove an account's host binding (admin)", api.OpIdentityAccountUnbind, "cli.confirm.identity.account.unbind"),
		e.accountAttrCmd())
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
					rows = append(rows, []string{"channel", l.Channel, e.cat.T("cli.status.setting.channel", map[string]string{"n": strconv.Itoa(l.Current)})})
				}
				e.table("cli.table.system.config", rows)
			})
		}}
	ctlRestart := e.yesFlag(&cobra.Command{Use: "restart", Short: "restart the control service: the receipt comes back first, the restart follows it (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if err := e.confirm("cli.confirm.system.control.restart", nil); err != nil {
				return err
			}
			var r api.Receipt
			return e.call(api.OpSystemControlRestart, api.Empty{}, &r, func() { fmt.Fprintln(e.out, e.text(r.Text)); e.say("cli.status.op", map[string]string{"id": r.OpID}) })
		}})
	ctlRekey := e.yesFlag(&cobra.Command{Use: "rekey", Short: "rotate the control service's master key: a next key is sealed, the control service restarts, reseals every sealed record and makes the next key current (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if err := e.confirm("cli.confirm.system.control.rekey", nil); err != nil {
				return err
			}
			var r api.Receipt
			return e.call(api.OpSystemControlRekey, api.Empty{}, &r, func() { fmt.Fprintln(e.out, e.text(r.Text)); e.say("cli.status.op", map[string]string{"id": r.OpID}) })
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
			if err := e.confirm("cli.confirm.identity.totp.begin", nil); err != nil {
				return err
			}
			return e.call(api.OpIdentityTOTPBegin, api.Empty{}, &r, func() {
				e.say("cli.status.totp.begin", map[string]string{"secret": r.Secret, "uri": r.URI})
			})
		}}
	confirm := &cobra.Command{Use: "confirm CODE", Short: "finish binding with the first code from your authenticator", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpIdentityTOTPConfirm, api.TOTPCodeParams{Code: a[0]}, "cli.confirm.identity.totp.confirm", nil)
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
			return e.write(api.OpIdentityTOTPDisable, api.TOTPDisableParams{Account: user, Code: code}, "cli.confirm.identity.totp.disable", map[string]string{"name": user})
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
				e.table("cli.table.audit.authz", rows)
				e.nextPage(rs.NextCursor)
			})
		}}
	f.flags(list)
	verify := &cobra.Command{Use: "verify", Short: "verify the authorization audit hash chain (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.AuditVerifyResult
			err := e.call(api.OpAuditAuthzVerify, api.Empty{}, &r, func() {
				e.say("cli.status.audit.verify", map[string]string{"text": e.text(r.Text), "records": strconv.FormatInt(r.Records, 10), "head": r.Head})
			})
			if err == nil && !r.OK && !e.json {
				return usagek("cli.usage.authz_audit_broken", map[string]string{"seq": strconv.FormatInt(r.BadSeq, 10)})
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
			return q, usagek("cli.usage.rfc3339", map[string]string{"value": t.s})
		}
		*t.dst = v.Unix()
	}
	return q, nil
}

// nextPage tells how to read the next page of a list, when there is one.
func (e *env) nextPage(cursor string) {
	if cursor != "" {
		e.say("cli.status.more", map[string]string{"cursor": cursor})
	}
}
