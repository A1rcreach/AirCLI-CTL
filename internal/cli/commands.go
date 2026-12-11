package cli

import (
	"encoding/json"
	"fmt"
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
			return e.call(api.OpWhoami, api.Empty{}, &r, func() {
				fmt.Fprintf(e.out, "user: %s (uid %d)\nrole: %s\ngroups: %s\n", r.User, r.UID, r.Role, strings.Join(r.Groups, ","))
			})
		}}
}

func (e *env) renderServices(ss []api.ServiceInfo) {
	var rows [][]string
	for _, s := range ss {
		live := s.ActiveState
		if s.SubState != "" {
			live += "/" + s.SubState
		}
		drift := strings.Join(s.Drift, ",")
		rows = append(rows, []string{s.Name, s.Kind, s.Origin, s.State, s.Unit, live, s.RunAs, drift})
	}
	e.table("NAME\tKIND\tORIGIN\tSTATE\tUNIT\tLIVE\tRUN-AS\tDRIFT", rows)
}

func (e *env) status() *cobra.Command {
	var watch bool
	c := &cobra.Command{Use: "status", Short: "managed services, live state and drift", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.StatusResult
			if err := e.call(api.OpStatus, api.Empty{}, &r, func() {
				e.renderServices(r.Services)
				fmt.Fprintf(e.out, "drift: %d  listening ports: %v\n", r.Drift, r.Ports)
			}); err != nil || !watch {
				return err
			}
			return e.follow(0)
		}}
	c.Flags().BoolVar(&watch, "watch", false, "then follow the event stream")
	return c
}

func (e *env) health() *cobra.Command {
	return &cobra.Command{Use: "health", Short: "structured health counters (JSON)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return e.call(api.OpHealth, api.Empty{}, nil, nil) }}
}

func (e *env) printEvent(ev api.Event) {
	if e.json {
		b, _ := json.Marshal(ev)
		fmt.Fprintln(e.out, string(b))
		return
	}
	fmt.Fprintf(e.out, "%d %s %-14s %-28s %s\n", ev.Seq, time.Unix(ev.TS, 0).Format(time.RFC3339), ev.Kind, ev.Subject, ev.Data)
}

func (e *env) follow(since int64) error {
	c, err := apiclient.Dial(e.socket)
	if err != nil {
		return err
	}
	defer c.Close()
	return c.Stream(api.OpEvents, api.EventsParams{Since: since, Follow: true}, func(raw json.RawMessage, more bool) error {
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
	var since int64
	var limit int
	var follow bool
	c := &cobra.Command{Use: "events", Short: "unit state changes, drift and operation events", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if follow {
				return e.follow(since)
			}
			var evs []api.Event
			return e.call(api.OpEvents, api.EventsParams{Since: since, Limit: limit}, &evs, func() {
				for _, ev := range evs {
					e.printEvent(ev)
				}
			})
		}}
	c.Flags().Int64Var(&since, "since", 0, "only events after this sequence number")
	c.Flags().IntVarP(&limit, "limit", "n", 100, "maximum events")
	c.Flags().BoolVarP(&follow, "follow", "f", false, "stream new events")
	return c
}

func kv(list []string, flag string) (map[string]string, error) {
	m := map[string]string{}
	for _, s := range list {
		k, v, ok := strings.Cut(s, "=")
		if !ok || k == "" {
			return nil, usagef("--%s expects KEY=VALUE, got %q", flag, s)
		}
		m[k] = v
	}
	return m, nil
}

func (e *env) serviceCmd() *cobra.Command {
	name := func(op api.Op, use, short, verb string) *cobra.Command {
		return e.yesFlag(&cobra.Command{Use: use + " NAME", Short: short, Args: cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, a []string) error {
				return e.write(op, api.NameParams{Name: a[0]}, fmt.Sprintf("%s service %s?", verb, a[0]))
			}})
	}
	// create
	var p api.ServiceCreateParams
	var execStart, envPaths, envs []string
	var recipe string
	create := e.yesFlag(&cobra.Command{Use: "create NAME", Short: "create a managed service record and its directories", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			req := p
			if recipe != "" {
				b, err := os.ReadFile(recipe)
				if err != nil {
					return err
				}
				dec := json.NewDecoder(strings.NewReader(string(b)))
				dec.DisallowUnknownFields()
				if err := dec.Decode(&req); err != nil {
					return usagef("recipe: %v", err)
				}
			}
			req.Name = a[0]
			if len(execStart) > 0 {
				req.ExecStart = execStart
			}
			var err error
			if len(envPaths) > 0 {
				if req.EnvironmentPaths, err = kv(envPaths, "env-path"); err != nil {
					return err
				}
			}
			if len(envs) > 0 {
				if req.Environment, err = kv(envs, "env"); err != nil {
					return err
				}
			}
			return e.write(api.OpServiceCreate, req, fmt.Sprintf("create service %s?", a[0]))
		}})
	f := create.Flags()
	f.StringVar(&p.Kind, "kind", "", "server|workspace|agents|container")
	f.StringArrayVar(&execStart, "exec-start", nil, "ExecStart argv element (repeat for each argument)")
	f.StringArrayVar(&p.Directories, "dir", nil, "directory to create under the service dir (repeatable)")
	f.StringVar(&p.WorkingDirectory, "workdir", "", "working directory relative to the service dir")
	f.StringArrayVar(&envPaths, "env-path", nil, "KEY=REL environment path (repeatable)")
	f.StringArrayVar(&envs, "env", nil, "KEY=VALUE environment variable (repeatable)")
	f.StringVar(&p.Restart, "restart", "", "on-failure|always|no")
	f.StringVar(&p.Description, "description", "", "description")
	f.StringVar(&recipe, "recipe", "", "JSON recipe with the same fields as the API")

	var all bool
	list := &cobra.Command{Use: "list", Short: "list managed and registered services", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.ServiceListResult
			return e.call(api.OpServiceList, api.ServiceListParams{All: all}, &r, func() {
				e.renderServices(r.Services)
				if all {
					fmt.Fprintln(e.out)
					var rows [][]string
					for _, u := range r.Units {
						rows = append(rows, []string{u.Name, u.Class, u.ActiveState + "/" + u.SubState, u.FileState})
					}
					e.table("UNIT\tCLASS\tLIVE\tFILE", rows)
				}
			})
		}}
	list.Flags().BoolVar(&all, "all", false, "also list every systemd service unit with its class")

	statusCmd := &cobra.Command{Use: "status NAME", Short: "service record and live state", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var s api.ServiceInfo
			return e.call(api.OpServiceStatus, api.NameParams{Name: a[0]}, &s, func() {
				e.renderServices([]api.ServiceInfo{s})
				fmt.Fprintf(e.out, "target: %s  restarts: %d  unit file: %s\ndesired: %s\n", s.Target, s.NRestarts, s.FileState, desiredString(s.Desired))
			})
		}}
	var lines int
	logs := &cobra.Command{Use: "logs NAME", Short: "recent journal lines (secrets redacted)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.LogsResult
			return e.call(api.OpServiceLogs, api.ServiceLogsParams{Name: a[0], Lines: lines}, &r, func() {
				for _, l := range r.Lines {
					fmt.Fprintln(e.out, l)
				}
			})
		}}
	logs.Flags().IntVarP(&lines, "lines", "n", 100, "number of lines")
	unit := &cobra.Command{Use: "unit NAME", Short: "full unit text (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.UnitTextResult
			return e.call(api.OpServiceUnit, api.NameParams{Name: a[0]}, &r, func() { fmt.Fprint(e.out, r.Text) })
		}}
	var ap api.ServiceAdoptParams
	adopt := e.yesFlag(&cobra.Command{Use: "adopt UNIT", Short: "take over an external unit (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			req := ap
			req.Unit = a[0]
			return e.write(api.OpServiceAdopt, req, fmt.Sprintf("adopt unit %s as %s?", a[0], ap.Name))
		}})
	adopt.Flags().StringVar(&ap.Name, "name", "", "service name")
	adopt.Flags().StringVar(&ap.Kind, "kind", "", "kind")
	var rp api.ServiceRegisterParams
	register := e.yesFlag(&cobra.Command{Use: "register NAME", Short: "record a service without managing it (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			req := rp
			req.Name = a[0]
			return e.write(api.OpServiceRegister, req, fmt.Sprintf("register %s?", a[0]))
		}})
	rf := register.Flags()
	rf.StringVar(&rp.Kind, "kind", "", "kind")
	rf.StringVar(&rp.Target, "target", "", "absolute directory")
	rf.StringVar(&rp.Unit, "unit", "", "existing unit name")
	rf.IntSliceVar(&rp.Ports, "port", nil, "port the service must be listening on (repeatable; reported only)")
	rf.StringArrayVar(&rp.Paths, "path", nil, "related path (repeatable)")
	rf.StringArrayVar(&rp.Containers, "container", nil, "docker container (repeatable)")
	rf.StringVar(&rp.Note, "note", "", "note")

	var ra api.ApproveRunAsParams
	raApprove := e.yesFlag(&cobra.Command{Use: "approve NAME", Short: "approve a run-as exception bound to the current spec (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			req := ra
			req.Name = a[0]
			return e.write(api.OpServiceApproveRunAs, req, fmt.Sprintf("approve %s to run as %s:%s?", a[0], ra.User, ra.Group))
		}})
	raApprove.Flags().StringVar(&ra.User, "user", "", "run-as user")
	raApprove.Flags().StringVar(&ra.Group, "group", "", "run-as group")
	raApprove.Flags().StringVar(&ra.Reason, "reason", "", "reason")
	var sb api.ApproveSandboxParams
	sbApprove := e.yesFlag(&cobra.Command{Use: "approve NAME", Short: "approve NoNewPrivileges=no for the current spec (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			req := sb
			req.Name = a[0]
			return e.write(api.OpServiceApproveSandbox, req, fmt.Sprintf("approve sandbox exception for %s?", a[0]))
		}})
	sbApprove.Flags().StringVar(&sb.Reason, "reason", "", "reason")

	return group("service", "managed services",
		create,
		name(api.OpServiceInstall, "install", "render, write, enable and start the unit", "install"),
		name(api.OpServiceStart, "start", "start the unit", "start"),
		name(api.OpServiceStop, "stop", "stop the unit", "stop"),
		name(api.OpServiceRestart, "restart", "restart the unit", "restart"),
		name(api.OpServiceDisable, "disable", "disable the unit", "disable"),
		name(api.OpServiceUninstall, "uninstall", "stop, disable and remove the unit (record kept)", "uninstall"),
		name(api.OpServiceDelete, "delete", "delete the record (unit must be uninstalled; data kept)", "delete"),
		list, statusCmd, logs, unit,
		name(api.OpServiceBackup, "backup", "archive the service directory as the service user", "back up"),
		adopt,
		name(api.OpServiceRestore, "restore", "restore the original unit of an adopted service (admin)", "restore"),
		register,
		e.setDesired(),
		group("run-as", "run-as exceptions", raApprove, name(api.OpServiceRevokeRunAs, "revoke", "revoke the run-as exception", "revoke run-as for")),
		group("sandbox", "sandbox exceptions", sbApprove, name(api.OpServiceRevokeSandbox, "revoke", "revoke the sandbox exception", "revoke sandbox exception for")),
	)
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
			return e.write(api.OpUserCreate, api.UserCreateParams{Name: a[0], Kind: kind}, fmt.Sprintf("create %s user %s?", kind, a[0]))
		}})
	create.Flags().StringVar(&kind, "kind", "human", "human|bot")
	var lp api.UserListParams
	list := &cobra.Command{Use: "list", Short: "list login users", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var us []api.UserInfo
			return e.call(api.OpUserList, lp, &us, func() { e.renderUsers(us) })
		}}
	list.Flags().StringVar(&lp.Kind, "kind", "", "human|bot")
	list.Flags().StringVar(&lp.Group, "group", "", "only members of this group")
	show := &cobra.Command{Use: "show NAME", Short: "show one user with keys", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var u api.UserInfo
			return e.call(api.OpUserShow, api.NameParams{Name: a[0]}, &u, func() {
				e.renderUsers([]api.UserInfo{u})
				e.renderKeys(u.Keys)
			})
		}}
	return group("user", "login users",
		create, list, show,
		name(api.OpUserDisable, "disable", "disable login (admin)"),
		name(api.OpUserEnable, "enable", "enable login (admin)"),
		name(api.OpUserDelete, "delete", "delete user and home (admin)"),
		group("sudo", "sudo grants",
			name(api.OpUserGrantSudo, "grant", "grant passwordless sudo (admin)"),
			name(api.OpUserRevokeSudo, "revoke", "revoke sudo (admin)")),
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
		return e.yesFlag(&cobra.Command{Use: use + " GROUP USER", Short: short, Args: cobra.ExactArgs(2),
			RunE: func(_ *cobra.Command, a []string) error {
				return e.write(op, api.GroupMemberParams{Group: a[0], User: a[1]}, fmt.Sprintf("%s %s %s?", use, a[0], a[1]))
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
		member(api.OpGroupAddMember, "add-member", "add a member to an airctl group (admin)"),
		member(api.OpGroupRemoveMember, "remove-member", "remove a member (admin)"),
		list)
}

func (e *env) renderKeys(ks []api.KeyInfo) {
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
				return e.write(op, api.KeyRefParams{User: a[0], Fingerprint: a[1]}, fmt.Sprintf("%s key %s of %s?", use, a[1], a[0]))
			}})
	}
	list := &cobra.Command{Use: "list [USER]", Short: "list keys (live file + airctl state)", Args: cobra.MaximumNArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			p := api.KeyListParams{}
			if len(a) == 1 {
				p.User = a[0]
			}
			var ks []api.KeyInfo
			return e.call(api.OpKeyList, p, &ks, func() { e.renderKeys(ks) })
		}}
	var key, keyFile, kname string
	add := e.yesFlag(&cobra.Command{Use: "add USER", Short: "add one public key (self or admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			k, err := readKeyArg(key, keyFile)
			if err != nil {
				return err
			}
			return e.write(api.OpKeyAdd, api.KeyAddParams{User: a[0], PublicKey: k, Name: kname}, fmt.Sprintf("add key to %s?", a[0]))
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
			return e.write(api.OpKeyRotate, api.KeyRotateParams{User: a[0], OldFingerprint: old, PublicKey: k}, fmt.Sprintf("rotate key %s of %s?", old, a[0]))
		}})
	rotate.Flags().StringVar(&old, "old", "", "fingerprint to replace")
	rotate.Flags().StringVar(&rkey, "key", "", "new public key line")
	rotate.Flags().StringVar(&rfile, "key-file", "", "file with the new public key")
	var gname string
	generate := e.yesFlag(&cobra.Command{Use: "generate USER", Short: "generate a key pair; the private key stays in root's state dir (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.KeyGenerateResult
			if !e.yes {
				return usagef("key generate requires --yes")
			}
			return e.call(api.OpKeyGenerate, api.KeyGenerateParams{User: a[0], Name: gname}, &r, func() {
				fmt.Fprintf(e.out, "fingerprint: %s\npublic key: %s\nprivate key (root only): %s\nop: %s\n", r.Fingerprint, r.PublicKey, r.PrivatePath, r.OpID)
			})
		}})
	generate.Flags().StringVar(&gname, "name", "", "label")
	cleanup := e.yesFlag(&cobra.Command{Use: "cleanup USER", Short: "delete staged private keys (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpKeyCleanup, api.UserParams{User: a[0]}, fmt.Sprintf("delete staged private keys of %s?", a[0]))
		}})
	return group("key", "SSH keys",
		list, add,
		ref(api.OpKeyDisable, "disable", "disable a key"),
		ref(api.OpKeyEnable, "enable", "enable a key"),
		ref(api.OpKeyRevoke, "revoke", "revoke a key"),
		rotate, generate, cleanup)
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

func (e *env) aptCmd() *cobra.Command {
	install := e.yesFlag(&cobra.Command{Use: "install PACKAGE", Short: "install a Debian package in a transient unit (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpAptInstall, api.AptInstallParams{Package: a[0]}, fmt.Sprintf("apt install %s?", a[0]))
		}})
	return group("apt", "packages", install)
}

func (e *env) auditCmd() *cobra.Command {
	var limit int
	list := &cobra.Command{Use: "list", Short: "recent audit records (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var rs []api.AuditRecord
			return e.call(api.OpAuditList, api.AuditListParams{Limit: limit}, &rs, func() {
				var rows [][]string
				for _, r := range rs {
					rows = append(rows, []string{strconv.FormatInt(r.Seq, 10), time.Unix(r.TS, 0).Format(time.RFC3339), r.User, r.Op, r.Decision, r.Outcome, r.Code})
				}
				e.table("SEQ\tTIME\tUSER\tOP\tDECISION\tOUTCOME\tCODE", rows)
			})
		}}
	list.Flags().IntVarP(&limit, "limit", "n", 50, "records")
	verify := &cobra.Command{Use: "verify", Short: "verify the audit hash chain (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.AuditVerifyResult
			err := e.call(api.OpAuditVerify, api.Empty{}, &r, func() {
				fmt.Fprintf(e.out, "%s (records %d, head %s)\n", r.Message, r.Records, r.Head)
			})
			if err == nil && !r.OK && !e.json {
				return fmt.Errorf("audit chain broken at seq %d", r.BadSeq)
			}
			return err
		}}
	anchor := &cobra.Command{Use: "anchor", Short: "write the chain head to journald now (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.OpResult
			return e.call(api.OpAuditAnchor, api.Empty{}, &r, func() { fmt.Fprintln(e.out, r.Message) })
		}}
	return group("audit", "audit chain", list, verify, anchor)
}

func (e *env) policyCmd() *cobra.Command {
	show := &cobra.Command{Use: "show", Short: "admin lists and group grants (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.PolicyResult
			return e.call(api.OpPolicyShow, api.Empty{}, &r, func() {
				fmt.Fprintf(e.out, "admin groups: %s\nadmin users: %s\n", strings.Join(r.AdminGroups, ","), strings.Join(r.AdminUsers, ","))
				var rows [][]string
				for _, g := range r.Grants {
					sel := "plain services"
					if !g.Selector.PlainOnly {
						sel = "any service"
					}
					if len(g.Selector.Names) > 0 {
						sel += " named " + strings.Join(g.Selector.Names, ",")
					}
					if len(g.Selector.Kinds) > 0 {
						sel += " of kind " + strings.Join(g.Selector.Kinds, ",")
					}
					rows = append(rows, []string{fmt.Sprint(g.ID), g.Group, strings.Join(g.Ops, ","), sel, g.Note})
				}
				if len(rows) > 0 {
					fmt.Fprintln(e.out)
					e.table("ID\tGROUP\tOPS\tSERVICES\tNOTE", rows)
				}
			})
		}}
	setGroups := e.yesFlag(&cobra.Command{Use: "set-admin-groups G[,G...]", Short: "set the admin groups (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpPolicySetAdminGroups, api.PolicyGroupsParams{Groups: strings.Split(a[0], ",")}, fmt.Sprintf("set admin groups to %s?", a[0]))
		}})
	setUsers := e.yesFlag(&cobra.Command{Use: "set-admin-users [U[,U...]]", Short: "set the admin users (admin; empty clears)", Args: cobra.MaximumNArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			users := []string{}
			if len(a) == 1 && a[0] != "" {
				users = strings.Split(a[0], ",")
			}
			return e.write(api.OpPolicySetAdminUsers, api.PolicyUsersParams{Users: users}, fmt.Sprintf("set admin users to %q?", strings.Join(users, ",")))
		}})
	var p api.PolicyGrantParams
	var ops, names, kinds string
	grant := e.yesFlag(&cobra.Command{Use: "grant GROUP --ops OP[,OP...]", Short: "grant a group service operations (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			p.Group, p.Ops, p.Services, p.Kinds = a[0], split(ops), split(names), split(kinds)
			what := "plain services"
			if p.AllowPrivileged {
				what = "ANY service, privileged ones included"
			}
			if err := e.confirm(fmt.Sprintf("grant group %s %s on %s?", p.Group, ops, what)); err != nil {
				return err
			}
			var r api.PolicyGrantResult
			return e.call(api.OpPolicyGrant, p, &r, func() { fmt.Fprintf(e.out, "grant %d added\n", r.ID) })
		}})
	grant.Flags().StringVar(&ops, "ops", "", "service operations (e.g. service.start,service.stop or service.*)")
	grant.Flags().StringVar(&names, "services", "", "only these services (default: all)")
	grant.Flags().StringVar(&kinds, "kinds", "", "only services of these kinds (default: all)")
	grant.Flags().BoolVar(&p.AllowPrivileged, "allow-privileged", false, "also cover services that are not plain")
	grant.Flags().StringVar(&p.Note, "note", "", "why the grant exists")
	_ = grant.MarkFlagRequired("ops")
	revoke := e.yesFlag(&cobra.Command{Use: "revoke ID", Short: "remove a group grant (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			id, err := strconv.ParseInt(a[0], 10, 64)
			if err != nil || id <= 0 {
				return usagef("grant id must be a positive number")
			}
			return e.write(api.OpPolicyRevoke, api.PolicyRevokeParams{ID: id}, fmt.Sprintf("revoke grant %d?", id))
		}})
	var as string
	explain := &cobra.Command{Use: "explain OP [RESOURCE]", Short: "show how policy decides an operation", Args: cobra.RangeArgs(1, 2),
		RunE: func(_ *cobra.Command, a []string) error {
			q := api.PolicyExplainParams{As: as, Op: a[0]}
			if len(a) == 2 {
				q.Resource = a[1]
			}
			var r api.PolicyExplainResult
			return e.call(api.OpPolicyExplain, q, &r, func() {
				verdict := "DENY"
				if r.Decision.Allow {
					verdict = "ALLOW"
				}
				fmt.Fprintf(e.out, "%s %s %s: %s by %s (%s)\n", r.Subject, r.Op, r.Resource, verdict, r.Decision.Rule, r.Decision.Reason)
				for _, s := range r.Trace {
					fmt.Fprintln(e.out, "  -", s)
				}
			})
		}}
	explain.Flags().StringVar(&as, "as", "", "explain for another user (admin)")
	return group("policy", "admin lists and group grants", show, setGroups, setUsers, grant, revoke, explain)
}

func split(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

func sortRows(rows [][]string) {
	for i := 1; i < len(rows); i++ {
		for j := i; j > 0 && rows[j][0] < rows[j-1][0]; j-- {
			rows[j], rows[j-1] = rows[j-1], rows[j]
		}
	}
}
