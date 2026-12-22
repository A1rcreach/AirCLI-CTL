package service

import (
	"context"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	dd "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/discovery"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Adopter is the one way a Docker object (a container or a compose
// project) becomes bound to a service record. An admin's adoption and
// registration and discovery's automatic registration all resolve the
// object the same way, derive the same anchors (the directories the
// object uses, which explain them in the directory scan), refuse an
// object another service claims (a project and its member containers
// exclude each other) and build the record the same way.
type Adopter struct{ m *Module }

// Adopter is the module's adopter.
func (m *Module) Adopter() Adopter { return Adopter{m} }

// DockerObject is a container or compose project as the host agent lists
// (Candidate) and observes (Obs) it, with the contract a service records
// of it and its anchors.
type DockerObject struct {
	Spec    svc.DockerSpec
	Obs     api.StateObjectResult
	Cand    api.Candidate
	Anchors []string
}

// Project reports whether the object is a compose project.
func (o DockerObject) Project() bool { return o.Spec.Project != "" }

// Key is the object's discovery key (compose/<project>, container/<name>).
func (o DockerObject) Key() string { return runtimes.DockerKey(o.Spec.Container, o.Spec.Project) }

// Label names the object for a message.
func (o DockerObject) Label() string {
	if o.Project() {
		return "compose project " + o.Spec.Project
	}
	return "container " + o.Spec.Container
}

// Ref is the object's runtime reference.
func (o DockerObject) Ref() api.RuntimeRef {
	return api.RuntimeRef{Kind: string(svc.RuntimeDocker), Docker: &api.DockerRef{Name: o.Spec.Container, ID: o.Spec.ID, Project: o.Spec.Project}}
}

// Running reports whether the object's observed phase counts as running
// (what an adoption records as its desired state).
func (o DockerObject) Running() bool {
	switch o.Obs.Phase {
	case "running", "starting", "degraded", "paused":
		return true
	}
	return false
}

// ObjectRef parses a discovery key into the Docker reference it names.
func ObjectRef(key string) (api.DockerRef, error) {
	kind, name, ok := runtimes.ParseDockerKey(key)
	switch {
	case ok && kind == runtimes.DockerCompose:
		return api.DockerRef{Project: name}, validate.ComposeProject(name)
	case ok:
		return api.DockerRef{Name: name}, validate.ContainerName(name)
	}
	return api.DockerRef{}, fault.User(fault.Invalid, "err.detail.service.invalid_object_compose_project_container_name", map[string]string{"object": fmt.Sprint(key)}, "invalid object %q (compose/<project> or container/<name>)", key)
}

// Resolve finds the object ref names (a compose project when it names
// one, else the container of its name) and observes it.
func (a Adopter) Resolve(ctx context.Context, ref api.DockerRef) (DockerObject, error) {
	all, err := a.m.Machine.Candidates(ctx)
	if err != nil {
		return DockerObject{}, err
	}
	return a.resolve(ctx, all, ref)
}

func (a Adopter) resolve(ctx context.Context, all api.CandidatesResult, ref api.DockerRef) (DockerObject, error) {
	if ref.Project != "" {
		if err := validate.ComposeProject(ref.Project); err != nil {
			return DockerObject{}, err
		}
		i := slices.IndexFunc(all.Candidates, func(x api.Candidate) bool {
			return x.Source == "compose" && x.Ref.Docker != nil && x.Ref.Docker.Project == ref.Project
		})
		if i < 0 {
			return DockerObject{}, fault.User(fault.NotFound, "err.detail.service.no_compose_project_no_container_carries", map[string]string{"project": fmt.Sprint(ref.Project)}, "no compose project %s (no container carries its label; is the docker runtime ready?)", ref.Project)
		}
		cand := all.Candidates[i]
		o, err := a.m.Machine.Object(ctx, api.StateObjectParams{Ref: cand.Ref})
		if err != nil {
			return DockerObject{}, err
		}
		if !o.Present || o.Native.Compose == nil {
			return DockerObject{}, fault.User(fault.Conflict, "err.detail.service.compose_project_is_gone", map[string]string{"project": ref.Project, "value": o.Phase}, "compose project %s is gone (%s %s)", ref.Project, o.Phase, o.Reason.Key)
		}
		return DockerObject{Spec: svc.DockerSpec{Project: ref.Project}, Obs: o, Cand: cand, Anchors: anchors(cand)}, nil
	}
	if err := validate.ContainerName(ref.Name); err != nil {
		return DockerObject{}, err
	}
	i := slices.IndexFunc(all.Candidates, func(x api.Candidate) bool {
		return x.Source == "container" && x.Ref.Docker != nil && x.Ref.Docker.Name == ref.Name
	})
	if i < 0 {
		return DockerObject{}, fault.User(fault.NotFound, "err.detail.service.container_named_docker_runtime_ready_see", map[string]string{"named": fmt.Sprint(ref.Name)}, "no container named %s (is the docker runtime ready? see runtime list)", ref.Name)
	}
	cand := all.Candidates[i]
	o, err := a.m.Machine.Object(ctx, api.StateObjectParams{Ref: cand.Ref})
	if err != nil {
		return DockerObject{}, err
	}
	if !o.Present || o.Native.Docker == nil {
		return DockerObject{}, fault.User(fault.Conflict, "err.detail.service.container_is_gone", map[string]string{"container": ref.Name, "value": o.Phase}, "container %s is gone (%s %s)", ref.Name, o.Phase, o.Reason.Key)
	}
	if ref.ID != "" && ref.ID != cand.Ref.Docker.ID {
		return DockerObject{}, fault.User(fault.Conflict, "err.detail.service.container_is_now_not", map[string]string{"container": fmt.Sprint(ref.Name), "id": fmt.Sprint(cand.Ref.Docker.ID), "want": fmt.Sprint(ref.ID)}, "container %s is %s now, not %s", ref.Name, cand.Ref.Docker.ID, ref.ID)
	}
	ds := svc.DockerSpec{Container: ref.Name, ID: cand.Ref.Docker.ID, Restart: o.Native.Docker.Restart}
	return DockerObject{Spec: ds, Obs: o, Cand: cand, Anchors: anchors(cand)}, nil
}

// anchors are the directories a Docker object uses: a project's working
// directory and its members' bind sources, a container's bind sources
// (clean absolute paths, sorted, each once; the root never: it would
// explain everything).
func anchors(c api.Candidate) []string {
	out := []string{}
	d := c.Docker
	if d == nil {
		return out
	}
	add := func(p string) {
		if !strings.HasPrefix(p, "/") {
			return
		}
		p = path.Clean(p)
		if p != "/" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	if c.Source == "compose" {
		add(d.WorkingDir)
	}
	for _, b := range d.Binds {
		add(b)
	}
	slices.Sort(out)
	return out
}

// Exclusive refuses o when another service than self claims it or a part
// of it: the same object, a member container of the project o is, or the
// project the container o is a member of.
func (a Adopter) Exclusive(ctx context.Context, o DockerObject, self string) error {
	return a.m.Store.Read(ctx, func(tx Repo) error {
		all, err := tx.ListServices()
		if err != nil {
			return err
		}
		if who, why := claimedBy(all, o, self); who != "" {
			for _, r := range all {
				if r.Name() == who && r.Collectable() {
					// a discovered registration is taken over under its own
					// name (adopting it pins it), never claimed twice
					return fault.User(fault.Conflict, "err.detail.service.which_discovery_registered_adopt", map[string]string{"name": fmt.Sprint(o.Label()), "origin": fmt.Sprint(why), "service": fmt.Sprint(who), "as": fmt.Sprint(who)}, "%s %s service %s, which discovery registered: adopt it as %s to take it over", o.Label(), why, who, who)
				}
			}
			return fault.User(fault.Conflict, "err.detail.service.service", map[string]string{"service": fmt.Sprint(o.Label())}, "%s %s service %s", o.Label(), why, who)
		}
		return nil
	})
}

// claimedBy is the service other than self claiming o or a part of it,
// and how ("" when none): the exclusivity rules discovery applies too
// (control/domain/discovery.Judge).
func claimedBy(all []svc.Record, o DockerObject, self string) (string, string) {
	own := dd.Owners{Projects: map[string]string{}, Containers: map[string]string{}}
	for _, r := range all {
		d := r.Spec.Runtime.Docker
		switch {
		case d == nil || r.Name() == self:
		case d.Project != "":
			own.Projects[d.Project] = r.Name()
		case d.Container != "":
			own.Containers[d.Container] = r.Name()
		}
	}
	ref, d := o.Cand.Ref.Docker, o.Cand.Docker
	if ref == nil {
		return "", ""
	}
	objs := []dd.Unit{{Kind: dd.KindContainer, Name: ref.Name}}
	if o.Project() {
		objs[0] = dd.Unit{Kind: dd.KindProject, Name: ref.Project}
		if d != nil {
			for _, x := range d.Members {
				objs = append(objs, dd.Unit{Kind: dd.KindContainer, Name: x.Name, Project: ref.Project})
			}
		}
	} else if d != nil {
		objs[0].Project, objs[0].Oneoff = d.Project, d.Oneoff
	}
	vs := dd.Judge(objs, own)
	switch v := vs[0]; {
	case string(v.Rule) == dd.RuleClaimed && v.ViaProject:
		return v.Service, "is a member of compose project " + objs[0].Project + ", which belongs to"
	case string(v.Rule) == dd.RuleClaimed:
		return v.Service, "already belongs to"
	case string(v.Rule) == dd.RuleSplit:
		for i, m := range vs[1:] {
			if string(m.Rule) == dd.RuleClaimed {
				return m.Service, "has member container " + objs[i+1].Name + ", which belongs to"
			}
		}
	}
	return "", ""
}

// Binding is how Bind binds an object: the service name and origin
// (adopted: AirCreach acts on it; registered: observed only), the record
// bound again (the same object under the same service; nil for a new
// service), and the marks: Auto (discovery registered it), Pinned (an
// admin took it over: discovery never collects it).
type Binding struct {
	Name   string
	Origin svc.Origin
	Prev   *svc.Record
	Auto   bool
	Pinned bool
	// Monitor is a new service's monitoring (Prev keeps its own).
	Monitor svc.MonitorConfig
}

// Bind builds the record binding o by b: a new record, or Prev bound
// again (its identity, notes, monitoring and policy kept; its anchors
// and the object's ID follow the object). An adoption records the
// observed state as desired; nothing on the machine changes.
func (a Adopter) Bind(ctx context.Context, o DockerObject, b Binding) (svc.Record, error) {
	if reserved(b.Name) {
		return svc.Record{}, fault.User(fault.Invalid, "err.detail.service.service_names_starting_airctl_reserved", nil, "service names starting with airctl are reserved")
	}
	next := svc.Record{Origin: b.Origin, Auto: b.Auto, Pinned: b.Pinned, Monitor: b.Monitor,
		Spec: svc.Spec{Name: b.Name, Runtime: svc.RuntimeSpec{Kind: svc.RuntimeDocker}}}
	if p := b.Prev; p != nil {
		next.ID, next.Revision, next.Note, next.Monitor = p.ID, p.Revision, p.Note, p.Monitor
		next.Spec.Description, next.Spec.DependsOn, next.Spec.ListenPorts = p.Spec.Description, p.Spec.DependsOn, p.Spec.ListenPorts
		next.Spec.Desired.Policy = p.Spec.Desired.Policy
		next.Auto, next.Pinned = p.Auto || b.Auto, p.Pinned || b.Pinned
	}
	next.Monitor.Anchors = slices.Clone(o.Anchors)
	ds := o.Spec
	next.Spec.Runtime.Docker = &ds
	if b.Origin == svc.OriginAdopted {
		next.Spec.Desired.State = svc.RunStopped
		if o.Running() {
			next.Spec.Desired.State = svc.RunRunning
		}
	}
	h, err := a.m.layout(ctx)
	if err != nil {
		return svc.Record{}, err
	}
	ops := h.ops()
	next.Spec.Normalize(b.Origin, h.defaults())
	if err := checkSpec(next.Spec, b.Origin, nil, ops); err != nil {
		return svc.Record{}, err
	}
	if err := a.Exclusive(ctx, o, b.Name); err != nil {
		return svc.Record{}, err
	}
	return next, nil
}

// preview is the digest an adoption's dry run answers and its real run
// sends back: the contract, the desired state and the revision.
func preview(next svc.Record) string {
	return sha256hex.Sum([]byte(svc.Digest(next.Spec) + ":" + next.Spec.Desired.State + ":" + strconv.FormatInt(next.Revision, 10)))
}
