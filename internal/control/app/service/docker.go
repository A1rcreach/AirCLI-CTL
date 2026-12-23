package service

import (
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// A managed Docker service is a container airctl creates from the
// record: install registers the service (its service directory and the
// bind sources created) and creates and starts the container in one plan
// (the extension create, PlanOnly); uninstall removes the container alone
// (the extension remove, final; named volumes stay). Either binds the
// record to the container the host agent's registration names afterwards.
// Applying a changed contract to an installed container is uninstall
// and install again.

// managedContainer reports a managed Docker service.
func managedContainer(rec svc.Record) bool {
	return rec.Origin == svc.OriginManaged && rec.Spec.Runtime.Docker != nil
}

// containerLabel marks the containers airctl created; its value is the
// service.
const containerLabel = "airctl.service"

// dockerCreate is the create extension's params for a record: binds
// under its service directory dir (svc.Roots.Dir).
func dockerCreate(dir string, s svc.Spec) api.DockerCreate {
	d := s.Runtime.Docker
	out := api.DockerCreate{Container: d.Container, Image: d.Image, Command: append([]string{}, d.Command...), Env: envList(d.Env),
		User: d.User, Ports: []api.DockerPortSpec{}, Mounts: []api.DockerMountSpec{}, Restart: d.Restart,
		Labels: map[string]string{containerLabel: s.Name}}
	for _, p := range d.Ports {
		out.Ports = append(out.Ports, api.DockerPortSpec(p))
	}
	for _, m := range d.Mounts {
		if m.Type == "bind" {
			m.Source = path.Join(dir, m.Source)
		}
		out.Mounts = append(out.Mounts, api.DockerMountSpec(m))
	}
	return out
}

func envList(env map[string]string) []string {
	out := make([]string, 0, len(env))
	for k, v := range env {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return out
}

// extStep is a plan step of a Docker extension on a service.
func extStep(name, ext, expect string, params any) (api.Step, error) {
	b, err := json.Marshal(params)
	if err != nil {
		return api.Step{}, err
	}
	return step(api.IntentServiceExt, name, expect, api.ExtStep{Runtime: api.RuntimeDocker, Name: ext, Params: b})
}

// installContainer creates and starts a managed service's container.
func (m *Module) installContainer(c *module.Call, rec svc.Record) (any, error) {
	name := rec.Name()
	if rec.Installed {
		return nil, fault.User(fault.Conflict, "err.detail.service.service_installed_uninstall_install_again_apply", map[string]string{"service": fmt.Sprint(name)}, "service %s is installed: uninstall it, then install it again to apply its contract", name)
	}
	h, err := m.layout(c.Ctx)
	if err != nil {
		return nil, err
	}
	dir, err := h.Roots.Dir(rec.Spec)
	if err != nil {
		return nil, err
	}
	create, err := extStep(name, api.ExtDockerCreate, "", dockerCreate(dir, rec.Spec))
	if err != nil {
		return nil, err
	}
	next := rec
	next.Installed = true
	next.Spec.Runtime.Docker = cloneDocker(rec.Spec.Runtime.Docker)
	next.Spec.Runtime.Docker.ID = ""
	next.Spec.Desired.State = svc.RunRunning
	st, err := m.put(c, next, rec.Revision, event{api.EventServiceInstalled, name, rec.Spec.Runtime.Docker.Container}, nil, []api.Step{create})
	if err != nil {
		return nil, err
	}
	after, _ := m.observe(c.Ctx, name, false)
	return result(st, api.Result("result.service.installed_container", "name", name, "container", rec.Spec.Runtime.Docker.Container, "phase", after.Phase)), nil
}

// uninstallContainer removes a managed service's container (its named
// volumes and its service directory stay); the step is final, so it is
// the plan's only one.
func (m *Module) uninstallContainer(c *module.Call, rec svc.Record, p *api.ServiceUninstallParams) (any, error) {
	name := rec.Name()
	if !rec.Installed {
		return nil, fault.User(fault.Conflict, "err.detail.service.is_not_installed", map[string]string{"service": fmt.Sprint(name)}, "service %s is not installed", name)
	}
	if p.Restart != nil {
		return nil, fault.User(fault.Invalid, "err.detail.service.service_managed_container_which_uninstall_remove", map[string]string{"service": fmt.Sprint(name)}, "service %s is a managed container, which the uninstall removes: restart does not apply", name)
	}
	remove, err := extStep(name, api.ExtDockerRemove, rec.Spec.Identity(), api.ExtRemoveParams{Name: name, Force: true})
	if err != nil {
		return nil, err
	}
	next := rec
	next.Installed = false
	next.Revision = rec.Revision + 1
	next.UpdatedAt = m.Env.Clock.Now().Unix()
	stored := next
	stored.Revision = rec.Revision
	st, err := m.commit(c, change{Record: &stored, Expect: rec.Revision, Bind: name}, event{api.EventServiceUninstalled, name, rec.Spec.Runtime.Docker.Container},
		name, next.Revision, remove)
	if err != nil {
		return nil, err
	}
	return result(st, api.Result("result.service.uninstalled_container", "name", name)), nil
}

func cloneDocker(d *svc.DockerSpec) *svc.DockerSpec {
	c := *d
	c.Command = slices.Clone(d.Command)
	c.Ports = slices.Clone(d.Ports)
	c.Mounts = slices.Clone(d.Mounts)
	c.Env = make(map[string]string, len(d.Env))
	for k, v := range d.Env {
		c.Env[k] = v
	}
	return &c
}

// sameObject is why an update may not change the runtime object ("" =
// it may): the container or workload a registration or adoption is
// stays as recorded (a workload's replicas change by scale only); a
// managed container keeps its name and the ID its install bound.
func sameObject(rec svc.Record, s *svc.Spec) error {
	old, d := rec.Spec.Runtime.Docker, s.Runtime.Docker
	if old == nil || d == nil {
		return nil
	}
	if rec.Origin == svc.OriginManaged {
		d.ID = old.ID
		if d.Container != old.Container {
			return fault.User(fault.Conflict, "err.detail.service.container_name_fixed", map[string]string{"name": s.Name, "container": old.Container}, "service %s is container %s; the container name cannot change", s.Name, old.Container)
		}
		return nil
	}
	if d.Container != old.Container || d.ID != old.ID || d.Restart != old.Restart {
		return fault.User(fault.Conflict, "err.detail.service.container_fixed", map[string]string{"name": s.Name, "container": old.Container}, "service %s is container %s; the container cannot change (adopt it again after it was recreated)", s.Name, old.Container)
	}
	return nil
}

// export renders a managed container as a docker run command and a
// compose service, for reading: airctl runs neither.
func (m *Module) export(c module.TypedCall[api.NameParams]) (any, error) {
	name := c.Params.Name
	rec, _, err := m.load(c.Ctx, name)
	if err != nil {
		return nil, err
	}
	if !managedContainer(rec) {
		return nil, fault.User(fault.Conflict, "err.detail.service.service_container_aircreach_creates_managed_dock", map[string]string{"service": fmt.Sprint(name)}, "service %s is not a container AirCreach creates (a managed docker service)", name)
	}
	h, err := m.layout(c.Ctx)
	if err != nil {
		return nil, err
	}
	dir, err := h.Roots.Dir(rec.Spec)
	if err != nil {
		return nil, err
	}
	d := dockerCreate(dir, rec.Spec)
	return api.ServiceExportResult{Run: runCommand(d), Compose: composeFile(d)}, nil
}

// shellQuote quotes one word for a POSIX shell.
func shellQuote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-./:=@,+") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func portArg(p api.DockerPortSpec) string {
	host := strconv.Itoa(p.Host)
	if p.HostIP != "" {
		ip := p.HostIP
		if strings.Contains(ip, ":") {
			ip = "[" + ip + "]"
		}
		host = ip + ":" + host
	}
	return fmt.Sprintf("%s:%d/%s", host, p.Container, p.Proto)
}

func mountArg(mt api.DockerMountSpec) string {
	s := fmt.Sprintf("type=%s,source=%s,target=%s", mt.Type, mt.Source, mt.Target)
	if mt.ReadOnly {
		s += ",readonly"
	}
	return s
}

func runCommand(d api.DockerCreate) string {
	words := []string{"docker", "run", "-d", "--name", d.Container, "--restart", d.Restart}
	for _, k := range sortedKeys(d.Labels) {
		words = append(words, "--label", k+"="+d.Labels[k])
	}
	if d.User != "" {
		words = append(words, "--user", d.User)
	}
	for _, e := range d.Env {
		words = append(words, "-e", e)
	}
	for _, p := range d.Ports {
		words = append(words, "-p", portArg(p))
	}
	for _, mt := range d.Mounts {
		words = append(words, "--mount", mountArg(mt))
	}
	words = append(words, d.Image)
	words = append(words, d.Command...)
	for i, w := range words {
		words[i] = shellQuote(w)
	}
	return strings.Join(words, " ")
}

// yamlQuote quotes a YAML scalar (a JSON string is a YAML string).
func yamlQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func composeFile(d api.DockerCreate) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w("services:")
	w("  %s:", d.Container)
	w("    container_name: %s", yamlQuote(d.Container))
	w("    image: %s", yamlQuote(d.Image))
	w("    restart: %s", yamlQuote(d.Restart))
	if d.User != "" {
		w("    user: %s", yamlQuote(d.User))
	}
	if len(d.Command) > 0 {
		w("    command:")
		for _, a := range d.Command {
			w("      - %s", yamlQuote(a))
		}
	}
	if len(d.Env) > 0 {
		w("    environment:")
		for _, e := range d.Env {
			w("      - %s", yamlQuote(e))
		}
	}
	if len(d.Ports) > 0 {
		w("    ports:")
		for _, p := range d.Ports {
			w("      - %s", yamlQuote(portArg(p)))
		}
	}
	var volumes []string
	if len(d.Mounts) > 0 {
		w("    volumes:")
		for _, mt := range d.Mounts {
			w("      - type: %s", mt.Type)
			w("        source: %s", yamlQuote(mt.Source))
			w("        target: %s", yamlQuote(mt.Target))
			if mt.ReadOnly {
				w("        read_only: true")
			}
			if mt.Type == "volume" && !slices.Contains(volumes, mt.Source) {
				volumes = append(volumes, mt.Source)
			}
		}
	}
	w("    labels:")
	for _, k := range sortedKeys(d.Labels) {
		w("      %s: %s", yamlQuote(k), yamlQuote(d.Labels[k]))
	}
	if len(volumes) > 0 {
		w("volumes:")
		for _, v := range volumes {
			w("  %s:", yamlQuote(v))
			w("    external: true")
		}
	}
	return b.String()
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
