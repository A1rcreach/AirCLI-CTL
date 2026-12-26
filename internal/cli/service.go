package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
)

func (e *env) renderServices(ss []api.ServiceInfo) {
	var rows [][]string
	for _, s := range ss {
		live := s.Phase
		switch {
		case s.Native != nil && s.Native.Systemd != nil:
			live += " (" + s.Native.Systemd.ActiveState + "/" + s.Native.Systemd.SubState + ")"
		case s.Native != nil && s.Native.Docker != nil:
			live += " (" + strings.Join(nonEmpty(s.Native.Docker.Status, s.Native.Docker.Health), "/") + ")"
		}
		state := "prepared"
		switch {
		case s.Origin == "registered":
			state = "registered"
		case s.Installed:
			state = "installed"
		}
		home := path.Join(s.Home, s.Group)
		if home == "" || home == "." {
			home = "-"
		}
		origin := s.Origin
		switch {
		case s.Auto && s.Pinned:
			origin += " (discovered, pinned)"
		case s.Auto:
			origin += " (discovered)"
		}
		rows = append(rows, []string{s.Name, home, origin, state, s.Ref.Object(), live, s.RunAs})
	}
	e.table("cli.table.service", rows)
}

func nonEmpty(ss ...string) []string {
	var out []string
	for _, s := range ss {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func kv(list []string, flag string) (map[string]string, error) {
	m := map[string]string{}
	for _, s := range list {
		k, v, ok := strings.Cut(s, "=")
		if !ok || k == "" {
			return nil, usagek("cli.usage.key_value", map[string]string{"flag": flag, "value": s})
		}
		m[k] = v
	}
	return m, nil
}

// credentials parses --credential NAME=REF[,deliver=…].
func credentials(list []string) ([]api.ServiceCredential, error) {
	out := []api.ServiceCredential{}
	for _, s := range list {
		head, opts, _ := strings.Cut(s, ",")
		name, ref, ok := strings.Cut(head, "=")
		if !ok || name == "" {
			return nil, usagek("cli.usage.credential", map[string]string{"value": s})
		}
		c := api.ServiceCredential{Name: name, Ref: ref}
		if opts != "" {
			k, v, ok := strings.Cut(opts, "=")
			if !ok || k != "deliver" {
				return nil, usagek("cli.usage.credential_deliver", map[string]string{"value": opts})
			}
			c.Deliver = v
		}
		out = append(out, c)
	}
	return out, nil
}

// readSpec reads a contract from a JSON file (unknown fields refused).
func readSpec(file string) (api.ServiceSpec, error) {
	var s api.ServiceSpec
	b, err := os.ReadFile(file)
	if err != nil {
		return s, err
	}
	if err := jsonstrict.Decode(b, &s); err != nil {
		return s, usagek("cli.usage.file_detail", map[string]string{"file": file})
	}
	return s, nil
}

func (e *env) serviceCreate() *cobra.Command {
	var s api.ServiceSpec
	var mon api.ServiceMonitorConfig
	var sd api.SystemdSpec
	var envs, envPaths, creds, ports, mounts []string
	var fromFile, runtime string
	var dk api.DockerSpec
	c := e.yesFlag(&cobra.Command{Use: "create NAME", Short: "create a managed service from its contract (a systemd unit, or a container airctl creates)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, a []string) error {
			req := s
			unitCfg := sd
			req.Runtime = api.RuntimeSpec{Kind: api.RuntimeSystemd, Systemd: &unitCfg}
			if fromFile != "" {
				var err error
				if req, err = readSpec(fromFile); err != nil {
					return err
				}
				if req.Runtime.Systemd == nil && req.Runtime.Docker == nil {
					return usagek("cli.usage.contract_part", map[string]string{"file": fromFile})
				}
			}
			req.Name = a[0]
			var err error
			switch {
			case runtime == api.RuntimeDocker && fromFile == "":
				if len(sd.Exec.Argv) > 0 || sd.Exec.WorkingDir != "" || len(envPaths) > 0 || len(creds) > 0 || sd.Run != (api.RunIdentity{}) || len(sd.Unit.ReadWritePaths) > 0 || sd.Unit.Hardening != "" {
					return usagek("cli.usage.systemd_flags", nil)
				}
				d := dk
				d.Restart = sd.Unit.Restart
				if d.Env, err = kv(envs, "env"); err != nil {
					return err
				}
				if d.Ports, err = dockerPorts(ports); err != nil {
					return err
				}
				if d.Mounts, err = dockerMounts(mounts); err != nil {
					return err
				}
				req.Runtime = api.RuntimeSpec{Kind: api.RuntimeDocker, Docker: &d}
				return e.write(api.OpServiceCreate, api.ServiceCreateParams{ServiceSpec: req, Monitor: mon}, "cli.confirm.service.create", map[string]string{"name": a[0]})
			case runtime != api.RuntimeSystemd && runtime != api.RuntimeDocker:
				return usagek("cli.usage.runtime", nil)
			case dk.Image != "" || len(dk.Command) > 0 || dk.User != "" || len(ports) > 0 || len(mounts) > 0:
				return usagek("cli.usage.docker_flags", nil)
			}
			if req.Runtime.Systemd == nil {
				return e.write(api.OpServiceCreate, api.ServiceCreateParams{ServiceSpec: req, Monitor: mon}, "cli.confirm.service.create", map[string]string{"name": a[0]})
			}
			if len(envs) > 0 {
				if req.Runtime.Systemd.Exec.Env, err = kv(envs, "env"); err != nil {
					return err
				}
			}
			if len(envPaths) > 0 {
				if req.Runtime.Systemd.Exec.EnvPaths, err = kv(envPaths, "env-path"); err != nil {
					return err
				}
			}
			if len(creds) > 0 {
				if req.Runtime.Systemd.Credentials, err = credentials(creds); err != nil {
					return err
				}
			}
			return e.write(api.OpServiceCreate, api.ServiceCreateParams{ServiceSpec: req, Monitor: mon}, "cli.confirm.service.create", map[string]string{"name": a[0]})
		}})
	f := c.Flags()
	f.StringVar(&s.Home, "home", "", "managed service root the service directory lives in (default: the default root; see service discovery root list)")
	f.StringVar(&s.Group, "group", "", "group directory within the root (a/b at most; the root's pattern decides how many levels)")
	f.StringVar(&s.Description, "description", "", "description")
	f.StringArrayVar(&sd.Exec.Argv, "exec", nil, "argv element (repeat for each argument; argv[0] absolute or relative to the service dir)")
	f.StringVar(&sd.Exec.WorkingDir, "workdir", "", "working directory relative to the service dir")
	f.StringArrayVar(&envs, "env", nil, "KEY=VALUE environment variable (repeatable; no secrets)")
	f.StringArrayVar(&envPaths, "env-path", nil, "KEY=REL environment path (repeatable)")
	f.StringVar(&sd.Run.User, "run-user", "", "run-as user (default: the ops identity; needs a run-as grant)")
	f.StringVar(&sd.Run.Group, "run-group", "", "run-as group")
	f.StringVar(&sd.Unit.Restart, "restart", "", "on-failure|always|no")
	f.StringArrayVar(&sd.Unit.ReadWritePaths, "rw-path", nil, "writable directory relative to the service dir (repeatable)")
	f.StringVar(&sd.Unit.Hardening, "hardening", "", "strict (default) | relaxed (needs a sandbox grant)")
	f.StringArrayVar(&creds, "credential", nil, "NAME=REF[,deliver=file|env:KEY|arg:N]: deliver the referenced secret (repeatable)")
	f.StringVar(&runtime, "runtime", api.RuntimeSystemd, "systemd | docker (a container airctl creates)")
	f.StringVar(&dk.Image, "image", "", "docker: the image (present on the engine: runtime ext docker image pull)")
	f.StringArrayVar(&dk.Command, "cmd", nil, "docker: command element (repeatable)")
	f.StringVar(&dk.User, "container-user", "", "docker: the user inside the container")
	f.StringArrayVar(&ports, "publish", nil, "docker: publish [IP:]HOST:CONTAINER[/tcp|udp] (repeatable)")
	f.StringArrayVar(&mounts, "mount", nil, "docker: bind:SOURCE:TARGET[:ro] (SOURCE relative to the service dir) or volume:NAME:TARGET[:ro] (repeatable)")
	f.StringArrayVar(&mon.Paths, "monitor-path", nil, "absolute path attributed to the service for monitoring (repeatable)")
	f.IntSliceVar(&s.ListenPorts, "port", nil, "TCP port the service must listen on (repeatable; runtime contract)")
	f.StringArrayVar(&mon.ExternalDeps, "external-dep", nil, "external dependency path (repeatable)")
	f.StringArrayVar(&s.DependsOn, "depends-on", nil, "dependency note (repeatable; stored and shown, never enforced)")
	f.StringVar(&fromFile, "from-file", "", "read the whole contract from a JSON file (flags then override)")
	return c
}

func (e *env) serviceUpdate() *cobra.Command {
	var fromFile string
	var revision int64
	c := e.yesFlag(&cobra.Command{Use: "update NAME", Short: "replace a service's contract (compare-and-swap)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			if fromFile == "" {
				return usagek("cli.usage.from_file", nil)
			}
			s, err := readSpec(fromFile)
			if err != nil {
				return err
			}
			s.Name = a[0]
			return e.write(api.OpServiceUpdate, api.ServiceUpdateParams{Spec: s, Revision: revision}, "cli.confirm.service.update", map[string]string{"name": a[0]})
		}})
	c.Flags().StringVar(&fromFile, "from-file", "", "JSON contract (as printed by service show --json under spec)")
	c.Flags().Int64Var(&revision, "revision", 0, "expected current revision (0 = the revision authorized now)")
	return c
}

// serviceUninstall: service uninstall NAME [--restart|--no-restart]. An
// adopted unit needs the restart choice (D-11): a flag, or the [y/N]
// question on a terminal; without either (not a terminal, or --yes) it
// is a usage error, never a guess. A managed unit has no choice.
func (e *env) serviceUninstall() *cobra.Command {
	var restart, noRestart bool
	c := e.yesFlag(&cobra.Command{Use: "uninstall NAME", Short: "remove airctl's drop-in: a managed unit is stopped, disabled and removed; an adopted unit is released, restarted with its vendor settings only if chosen (--restart/--no-restart; record kept)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			if restart && noRestart {
				return usagek("cli.usage.restart_choice", nil)
			}
			p := api.ServiceUninstallParams{Name: a[0]}
			if restart || noRestart {
				p.Restart = &restart
			}
			if p.Restart == nil {
				var r api.ServiceShowResult
				if _, err := e.fetch(api.OpServiceShow, api.NameParams{Name: a[0]}, &r); err != nil {
					return err
				}
				if r.Info.Origin == "adopted" {
					if !e.tty || e.yes {
						return usagek("cli.service.uninstall.choose", map[string]string{"name": a[0]})
					}
					choice := e.ask(e.cat.T("cli.service.uninstall.restart", map[string]string{"name": a[0]}))
					p.Restart = &choice
				}
			}
			key := "cli.confirm.service.uninstall"
			if p.Restart != nil && *p.Restart {
				key = "cli.confirm.service.uninstall.restart"
			} else if p.Restart != nil {
				key = "cli.confirm.service.uninstall.keep"
			}
			return e.write(api.OpServiceUninstall, p, key, map[string]string{"name": a[0]})
		}})
	c.Flags().BoolVar(&restart, "restart", false, "an adopted unit that runs is restarted with its vendor settings")
	c.Flags().BoolVar(&noRestart, "no-restart", false, "an adopted unit keeps running (with airctl's settings until its next restart)")
	return c
}

func (e *env) serviceExport() *cobra.Command {
	return &cobra.Command{Use: "export NAME", Short: "a managed container as docker run and compose (read only)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.ServiceExportResult
			return e.call(api.OpServiceExport, api.NameParams{Name: a[0]}, &r, func() {
				fmt.Fprintf(e.out, "%s\n\n%s", r.Run, r.Compose)
			})
		}}
}

func (e *env) renderServicePorts(s api.ServiceInfo) {
	if len(s.Ports) > 0 || len(s.DependsOn) > 0 {
		e.say("cli.status.service.ports", map[string]string{"ports": fmt.Sprint(s.Ports), "depends": strings.Join(s.DependsOn, ",")})
	}
	if len(s.ListeningPorts) > 0 {
		e.say("cli.status.service.listening", map[string]string{"ports": fmt.Sprint(s.ListeningPorts)})
	}
}

func (e *env) renderServiceShow(r api.ServiceShowResult) {
	e.renderServices([]api.ServiceInfo{r.Info})
	b, _ := json.MarshalIndent(r.Spec, "", "  ")
	e.say("cli.status.service.show", map[string]string{"revision": strconv.FormatInt(r.Info.Revision, 10), "plain": strconv.FormatBool(r.Plain), "grants": strings.Join(r.Grants, ",")})
	e.renderServicePorts(r.Info)
	if r.Stale {
		e.say("cli.status.service.stale", nil)
	}
	e.say("cli.status.service.contract", map[string]string{"text": string(b)})
}

func (e *env) renderServiceStatus(s api.ServiceInfo) {
	e.renderServices([]api.ServiceInfo{s})
	e.say("cli.status.service.target", map[string]string{"target": s.Target, "desired": desiredString(s.Desired)})
	if s.Reason.Key != "" {
		e.say("cli.status.service.reason", map[string]string{"reason": e.text(s.Reason)})
	}
	if s.Native != nil && s.Native.Systemd != nil {
		e.say("cli.status.service.systemd", map[string]string{"restarts": strconv.FormatUint(uint64(s.Native.Systemd.NRestarts), 10), "state": s.Native.Systemd.UnitFileState})
	}
	if s.Native != nil && s.Native.Docker != nil {
		d := s.Native.Docker
		e.say("cli.status.service.docker", map[string]string{"image": d.Image, "restarts": strconv.Itoa(d.RestartCount), "policy": d.Restart, "code": strconv.Itoa(d.ExitCode), "oom": strconv.FormatBool(d.OOMKilled)})
		for _, m := range d.Mounts {
			e.say("cli.status.service.mount", map[string]string{"mount": mountString(m)})
		}
	}
	e.renderServicePorts(s)
}

func (e *env) serviceShow() *cobra.Command {
	return &cobra.Command{Use: "show NAME", Short: "contract, facts and drift summary", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.ServiceShowResult
			return e.call(api.OpServiceShow, api.NameParams{Name: a[0]}, &r, func() {
				e.renderServiceShow(r)
			})
		}}
}

// setDesired: `service desired-state set NAME [flags]`. Only the given flags
// change; the rest is read from the current record first.
func (e *env) setDesired() *cobra.Command {
	var state, policy string
	var enabled bool
	c := e.yesFlag(&cobra.Command{Use: "set NAME", Short: "set the desired state reconcile converges to", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, a []string) error {
			var si api.ServiceInfo
			asJSON := e.json
			e.json = false // the status read is internal; only the write is printed
			err := e.call(api.OpServiceStatus, api.NameParams{Name: a[0]}, &si, func() {})
			e.json = asJSON
			if err != nil {
				return err
			}
			if si.Desired == nil {
				return usagek("cli.usage.no_desired", map[string]string{"name": a[0]})
			}
			d := *si.Desired
			f := cmd.Flags()
			if f.Changed("state") {
				d.State = state
			}
			if f.Changed("enabled") {
				d.Enabled = &enabled
			}
			if f.Changed("policy") {
				d.Policy = policy
			}
			return e.write(api.OpServiceDesiredStateSet, api.ServiceSetDesiredParams{Name: a[0], Desired: d}, "cli.confirm.service.desired", map[string]string{"name": a[0]})
		}})
	f := c.Flags()
	f.StringVar(&state, "state", "", "running|stopped")
	f.BoolVar(&enabled, "enabled", true, "whether the unit must be enabled (--enabled=false)")
	f.StringVar(&policy, "policy", "", "report|apply|auto")
	return c
}

func (e *env) serviceCmd() *cobra.Command {
	name := func(op api.Op, use, short, confirm string) *cobra.Command {
		return e.yesFlag(&cobra.Command{Use: use + " NAME", Short: short, Args: cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, a []string) error {
				return e.write(op, api.NameParams{Name: a[0]}, confirm, map[string]string{"name": a[0]})
			}})
	}
	list := &cobra.Command{Use: "list", Short: "list managed and registered services", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.ServiceListResult
			return e.call(api.OpServiceList, api.Empty{}, &r, func() { e.renderServices(r.Services) })
		}}

	statusCmd := &cobra.Command{Use: "status NAME", Short: "service record and live state", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var s api.ServiceInfo
			return e.call(api.OpServiceStatus, api.NameParams{Name: a[0]}, &s, func() {
				e.renderServiceStatus(s)
			})
		}}
	var lp api.ServiceLogsParams
	var follow bool
	logs := &cobra.Command{Use: "logs NAME", Short: "the service's logs (secrets redacted); --follow polls for new lines", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			req := lp
			req.Name = a[0]
			for {
				var r api.LogsResult
				if err := e.call(api.OpServiceLogs, req, &r, func() {
					for _, l := range r.Lines {
						fmt.Fprintln(e.out, l.Text)
					}
					if r.Cut {
						e.say("cli.status.service.logs.cut", nil)
					}
				}); err != nil || !follow {
					return err
				}
				req.Cursor = r.Cursor
				time.Sleep(time.Second)
			}
		}}
	logs.Flags().IntVarP(&lp.Tail, "lines", "n", 100, "number of last lines")
	logs.Flags().Int64Var(&lp.Since, "since", 0, "lines since this unix time instead")
	logs.Flags().StringVar(&lp.Cursor, "cursor", "", "lines after this cursor (from an earlier answer)")
	logs.Flags().BoolVarP(&follow, "follow", "f", false, "keep polling for new lines")
	stats := &cobra.Command{Use: "stats NAME", Short: "a resource sample of the service", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.Sample
			return e.call(api.OpServiceStats, api.NameParams{Name: a[0]}, &r, func() {
				e.say("cli.status.service.stats", map[string]string{"cpu": strconv.FormatInt(r.CPUNanos, 10), "rate": strconv.FormatInt(r.CPURate, 10), "mem": strconv.FormatInt(r.MemBytes, 10), "limit": strconv.FormatInt(r.MemLimit, 10), "tasks": strconv.FormatInt(r.Pids, 10), "read": strconv.FormatInt(r.IORead, 10), "write": strconv.FormatInt(r.IOWrite, 10), "rx": strconv.FormatInt(r.NetRx, 10), "tx": strconv.FormatInt(r.NetTx, 10), "at": strconv.FormatInt(r.At, 10)})
			})
		}}
	candidates := &cobra.Command{Use: "candidates", Short: "objects of the runtimes no service records (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.CandidatesResult
			return e.call(api.OpServiceCandidates, api.Empty{}, &r, func() {
				var rows [][]string
				for _, x := range r.Candidates {
					cg := ""
					if x.Process != nil {
						cg = x.Process.Cgroup
					}
					rows = append(rows, []string{x.Source, x.Ref.Object(), e.text(x.Summary), cg, e.text(x.Observed), e.text(x.Blocked)})
				}
				e.table("cli.table.candidate", rows)
				for _, rt := range r.Runtimes {
					if !rt.Listed && rt.Error.Key != "" {
						e.say("cli.status.candidate.runtime", map[string]string{"runtime": rt.Kind, "reason": e.text(rt.Error)})
					}
				}
			})
		}}
	unit := &cobra.Command{Use: "unit NAME", Short: "full unit text (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.UnitTextResult
			return e.call(api.OpServiceUnit, api.NameParams{Name: a[0]}, &r, func() { fmt.Fprint(e.out, r.Text) })
		}}
	e.attachUnitVersionCommands(unit)
	var ap api.ServiceAdoptParams
	var adoptDry bool
	var adoptContainer, adoptWorkload string
	var adoptProcess uint32
	adopt := e.yesFlag(&cobra.Command{Use: "adopt (UNIT | --container NAME | --workload NS/KIND/NAME | --process PID [--env NAME]...)", Short: "take over an external unit, a container, a Kubernetes workload or a process (admin): shows what is recorded, then asks", Args: cobra.MaximumNArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			req := ap
			var what string
			n := 0
			for _, given := range []bool{len(a) == 1, adoptContainer != "", adoptWorkload != "", adoptProcess != 0} {
				if given {
					n++
				}
			}
			switch {
			case n != 1:
				return usagek("cli.usage.adopt_one", nil)
			case len(req.Env) > 0 && adoptProcess == 0:
				return usagek("cli.usage.adopt_env", nil)
			case len(a) == 1:
				req.Source, req.Ref, what = "unit", api.RuntimeRef{Kind: api.RuntimeSystemd, Systemd: &api.SystemdRef{Unit: a[0]}}, e.cat.T("cli.status.adopt.what.unit", map[string]string{"name": a[0]})
			case adoptContainer != "":
				req.Source, req.Ref, what = "container", api.RuntimeRef{Kind: api.RuntimeDocker, Docker: &api.DockerRef{Name: adoptContainer}}, e.cat.T("cli.status.adopt.what.container", map[string]string{"name": adoptContainer})
			case adoptWorkload != "":
				k, err := workloadRef(adoptWorkload)
				if err != nil {
					return err
				}
				req.Source, req.Ref, what = "workload", api.RuntimeRef{Kind: api.RuntimeKube, Kube: k}, e.cat.T("cli.status.adopt.what.workload", map[string]string{"name": adoptWorkload})
			default:
				req.Source, req.Process, what = "process", &api.ProcessRef{PID: adoptProcess}, e.cat.T("cli.status.adopt.what.process", map[string]string{"pid": strconv.FormatUint(uint64(adoptProcess), 10)})
			}
			var r api.ServiceAdoptResult
			return e.previewed(api.OpServiceAdopt, &req, &adoptDry, "cli.confirm.service.adopt", map[string]string{"what": what, "name": ap.Name}, func(dry bool) {
				fmt.Fprintln(e.out, e.text(r.Text))
				if dry && r.Process != nil {
					e.say("cli.status.adopt.process", map[string]string{"pid": strconv.FormatUint(uint64(r.Process.Process.PID), 10), "user": r.Process.User, "group": r.Process.Group, "argv": strings.Join(r.Process.Argv, " "), "cwd": r.Process.Cwd, "tree": fmt.Sprint(r.Process.Tree), "ports": fmt.Sprint(r.Process.Ports)})
					e.say("cli.status.adopt.unit", map[string]string{"text": r.Unit})
				}
				for _, n := range r.Notes {
					e.say("cli.status.adopt.note", map[string]string{"note": e.text(n)})
				}
				if !dry && r.OpID != "" {
					e.say("cli.status.op", map[string]string{"id": r.OpID})
				}
			}, &r)
		}})
	adopt.Flags().StringVar(&ap.Name, "name", "", "service name")
	adopt.Flags().StringVar(&ap.Home, "home", "", "managed service root a handed-over process's service lives in (default: the default root)")
	adopt.Flags().StringVar(&ap.Group, "group", "", "group directory of a handed-over process's service")
	adopt.Flags().StringVar(&adoptContainer, "container", "", "adopt this docker container (by name; again after it was recreated)")
	adopt.Flags().StringVar(&adoptWorkload, "workload", "", "adopt this Kubernetes workload (namespace/deployment|statefulset|daemonset/name; again after it was created anew)")
	adopt.Flags().Uint32Var(&adoptProcess, "process", 0, "hand this live process (by PID) over to a managed systemd service")
	adopt.Flags().StringArrayVar(&ap.Env, "env", nil, "keep this environment variable of the process (repeatable)")
	adopt.Flags().BoolVar(&adoptDry, "dry-run", false, "only show what would be recorded")
	var rp api.ServiceRegisterParams
	var regUnit, regContainer, regCompose, regWorkload string
	register := e.yesFlag(&cobra.Command{Use: "register NAME", Short: "record a service airctl only supervises (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			req := rp
			req.Name = a[0]
			n := 0
			for _, given := range []string{regUnit, regContainer, regCompose, regWorkload} {
				if given != "" {
					n++
				}
			}
			switch {
			case n != 1:
				return usagek("cli.usage.candidate_one", nil)
			case regUnit != "":
				req.Ref = api.RuntimeRef{Kind: api.RuntimeSystemd, Systemd: &api.SystemdRef{Unit: regUnit}}
			case regContainer != "":
				req.Ref = api.RuntimeRef{Kind: api.RuntimeDocker, Docker: &api.DockerRef{Name: regContainer}}
			case regCompose != "":
				req.Ref = api.RuntimeRef{Kind: api.RuntimeDocker, Docker: &api.DockerRef{Project: regCompose}}
			case regWorkload != "":
				k, err := workloadRef(regWorkload)
				if err != nil {
					return err
				}
				req.Ref = api.RuntimeRef{Kind: api.RuntimeKube, Kube: k}
			}
			return e.write(api.OpServiceRegister, req, "cli.confirm.service.register", map[string]string{"name": a[0]})
		}})
	rf := register.Flags()
	rf.StringVar(&regUnit, "unit", "", "existing systemd unit name")
	rf.StringVar(&regContainer, "container", "", "existing docker container name")
	rf.StringVar(&regCompose, "compose", "", "existing compose project name")
	rf.StringVar(&regWorkload, "workload", "", "existing Kubernetes workload (namespace/deployment|statefulset|daemonset/name)")
	rf.StringVar(&rp.Run.User, "run-user", "", "expected run-as user (checked, never changed; systemd only)")
	rf.StringVar(&rp.Run.Group, "run-group", "", "expected run-as group (systemd only)")
	rf.IntSliceVar(&rp.Ports, "port", nil, "port the service must be listening on (repeatable; reported only)")
	rf.StringArrayVar(&rp.Paths, "monitor-path", nil, "absolute path attributed to the service (repeatable)")
	rf.StringArrayVar(&rp.ExternalDeps, "external-dep", nil, "external dependency path (repeatable)")
	rf.StringVar(&rp.Note, "note", "", "note")

	var ra api.GrantRunAsParams
	raGrant := e.yesFlag(&cobra.Command{Use: "grant NAME", Short: "grant the contract's run-as identity (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			req := ra
			req.Name = a[0]
			return e.write(api.OpServiceRunAsGrant, req, "cli.confirm.service.run_as.grant", map[string]string{"name": a[0], "user": ra.User, "group": ra.Group})
		}})
	raGrant.Flags().StringVar(&ra.User, "user", "", "run-as user (must be the contract's)")
	raGrant.Flags().StringVar(&ra.Group, "group", "", "run-as group (must be the contract's)")
	raGrant.Flags().StringVar(&ra.Reason, "reason", "", "reason")
	var sb api.GrantSandboxParams
	sbGrant := e.yesFlag(&cobra.Command{Use: "grant NAME", Short: "grant the contract's relaxed hardening (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			req := sb
			req.Name = a[0]
			return e.write(api.OpServiceSandboxGrant, req, "cli.confirm.service.sandbox.grant", map[string]string{"name": a[0]})
		}})
	sbGrant.Flags().StringVar(&sb.Reason, "reason", "", "reason")

	builtin := &cobra.Command{Use: "list", Short: "airctl's own services (the control service) and the commands that manage them", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.BuiltinListResult
			return e.call(api.OpServiceBuiltinList, api.Empty{}, &r, func() {
				var rows [][]string
				for _, b := range r.Services {
					rows = append(rows, []string{b.Name, b.Unit, b.ActiveState + "/" + b.SubState, fmt.Sprint(b.MainPID), b.Manage})
				}
				e.table("cli.table.builtin", rows)
			})
		}}

	return group("service", "managed services",
		group("builtin", "airctl's own services", builtin), e.serviceCreate(), e.serviceUpdate(), e.serviceShow(), e.serviceExport(), e.serviceCompose(),
		e.extCmd(api.ExtScopeService),
		name(api.OpServiceInstall, "install", "render, write, enable and start the unit", "cli.confirm.service.install"),
		name(api.OpServiceStart, "start", "start the unit", "cli.confirm.service.start"),
		name(api.OpServiceStop, "stop", "stop the unit", "cli.confirm.service.stop"),
		name(api.OpServiceRestart, "restart", "restart the unit", "cli.confirm.service.restart"),
		name(api.OpServiceReload, "reload", "reload the unit (its reload command)", "cli.confirm.service.reload"),
		name(api.OpServiceEnable, "enable", "enable the unit", "cli.confirm.service.enable"),
		name(api.OpServiceDisable, "disable", "disable the unit", "cli.confirm.service.disable"),
		e.serviceUninstall(),
		name(api.OpServiceDelete, "delete", "delete the record (unit must be uninstalled; data kept)", "cli.confirm.service.delete"),
		list, statusCmd, logs, stats, candidates, unit,
		e.serviceBackup(), e.serviceRestore(), e.serviceTemplate(),
		e.serviceDiscoveryCmd(), e.serviceMonitorCmd(),
		adopt,
		register,
		group("desired-state", "the desired state reconcile converges to", e.setDesired()),
		group("run-as", "run-as exceptions", raGrant, name(api.OpServiceRunAsRevoke, "revoke", "revoke the run-as exception", "cli.confirm.service.run_as.revoke")),
		group("sandbox", "sandbox exceptions", sbGrant, name(api.OpServiceSandboxRevoke, "revoke", "revoke the sandbox exception", "cli.confirm.service.sandbox.revoke")),
	)
}

// dockerPorts parses --publish values: [IP:]HOST:CONTAINER[/tcp|udp].
func dockerPorts(vs []string) ([]api.DockerPortSpec, error) {
	out := []api.DockerPortSpec{}
	for _, v := range vs {
		spec, proto, _ := strings.Cut(v, "/")
		i := strings.LastIndex(spec, ":")
		if i < 0 {
			return nil, usagek("cli.usage.publish", map[string]string{"value": v})
		}
		hostPart, cport := spec[:i], spec[i+1:]
		ip, hport := "", hostPart
		if j := strings.LastIndex(hostPart, ":"); j >= 0 {
			ip, hport = strings.Trim(hostPart[:j], "[]"), hostPart[j+1:]
		}
		h, err1 := strconv.Atoi(hport)
		c, err2 := strconv.Atoi(cport)
		if err1 != nil || err2 != nil {
			return nil, usagek("cli.usage.publish_ports", map[string]string{"value": v})
		}
		out = append(out, api.DockerPortSpec{Container: c, Host: h, Proto: proto, HostIP: ip})
	}
	return out, nil
}

// dockerMounts parses --mount values: TYPE:SOURCE:TARGET[:ro].
func dockerMounts(vs []string) ([]api.DockerMountSpec, error) {
	out := []api.DockerMountSpec{}
	for _, v := range vs {
		parts := strings.Split(v, ":")
		if len(parts) < 3 || len(parts) > 4 || len(parts) == 4 && parts[3] != "ro" {
			return nil, usagek("cli.usage.mount", map[string]string{"value": v})
		}
		out = append(out, api.DockerMountSpec{Type: parts[0], Source: parts[1], Target: parts[2], ReadOnly: len(parts) == 4})
	}
	return out, nil
}

// workloadRef parses a workload's namespace/kind/name.
func workloadRef(s string) (*api.KubeRef, error) {
	p := strings.Split(s, "/")
	if len(p) != 3 || p[0] == "" || p[1] == "" || p[2] == "" {
		return nil, usagek("cli.usage.workload", nil)
	}
	return &api.KubeRef{Namespace: p[0], Kind: p[1], Name: p[2]}, nil
}
