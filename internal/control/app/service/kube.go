package service

import (
	"context"
	"fmt"
	"slices"
	"strconv"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// workload is what a service records of the workload ns/kind/name: its
// UID as the host agent's candidates report it and the replicas a start
// restores (its replicas now, at least 1; none for a DaemonSet), with the
// host agent's observation and why it is only observed (a GitOps tool
// manages it: "" = adoptable).
func (m *Module) workload(ctx context.Context, r api.KubeRef) (svc.KubeSpec, api.StateObjectResult, api.Text, error) {
	k := svc.KubeSpec{Namespace: r.Namespace, Kind: r.Kind, Name: r.Name}
	if err := validate.KubeName(r.Namespace, "namespace"); err != nil {
		return k, api.StateObjectResult{}, api.Text{}, err
	}
	if err := validate.KubeKind(r.Kind); err != nil {
		return k, api.StateObjectResult{}, api.Text{}, err
	}
	if err := validate.KubeName(r.Name, "workload name"); err != nil {
		return k, api.StateObjectResult{}, api.Text{}, err
	}
	label := runtimes.WorkloadKey(r.Namespace, r.Kind, r.Name)
	all, err := m.Machine.Candidates(ctx)
	if err != nil {
		return k, api.StateObjectResult{}, api.Text{}, err
	}
	i := slices.IndexFunc(all.Candidates, func(x api.Candidate) bool {
		return x.Ref.Kube != nil && x.Ref.Kube.Namespace == r.Namespace && x.Ref.Kube.Kind == r.Kind && x.Ref.Kube.Name == r.Name
	})
	if i < 0 {
		return k, api.StateObjectResult{}, api.Text{}, fault.User(fault.NotFound, "err.detail.service.workload_kube_runtime_ready_namespace_allowed", map[string]string{"workload": fmt.Sprint(label)}, "no workload %s (is the kube runtime ready and the namespace allowed? see runtime list)", label)
	}
	cand := all.Candidates[i]
	o, err := m.Machine.Object(ctx, api.StateObjectParams{Ref: cand.Ref})
	if err != nil {
		return k, o, api.Text{}, err
	}
	if !o.Present || o.Native.Kube == nil {
		return k, o, api.Text{}, fault.User(fault.Conflict, "err.detail.service.workload_is_gone", map[string]string{"workload": label, "value": o.Phase}, "workload %s is gone (%s %s)", label, o.Phase, o.Reason.Key)
	}
	k.UID, k.Replicas = cand.Ref.Kube.UID, o.Native.Kube.Replicas
	return k, o, cand.Observed, nil
}

// adoptWorkload binds a Kubernetes workload that state.candidates offers
// to a service, or binds a service again to the workload created anew
// under its name (another UID). Nothing in the cluster changes: the
// desired state is the one observed (stopped when scaled to zero), the
// replicas a start restores those it has (at least 1). A workload a
// GitOps tool manages is refused: it can only be registered (observed),
// since airctl acting on it would fight that tool.
func (m *Module) adoptWorkload(c *module.Call, p *api.ServiceAdoptParams) (any, error) {
	if p.Ref.Kind != string(svc.RuntimeKube) || p.Ref.Kube == nil {
		return nil, fault.User(fault.Invalid, "err.detail.service.workload_adoption_names_kubernetes_workload", nil, "a workload adoption names a Kubernetes workload")
	}
	r := *p.Ref.Kube
	label := r.Label()
	if reserved(p.Name) {
		return nil, fault.User(fault.Invalid, "err.detail.service.service_names_starting_airctl_reserved", nil, "service names starting with airctl are reserved")
	}
	next := svc.Record{Origin: svc.OriginAdopted, Pinned: true, Monitor: monitorFromAPI(api.ServiceMonitorConfig{}, true), Spec: svc.Spec{Name: p.Name, Runtime: svc.RuntimeSpec{Kind: svc.RuntimeKube}}}
	if c.Grant.Resource.Service != nil {
		rec, _, err := m.load(c.Ctx, p.Name)
		if err != nil {
			return nil, err
		}
		if err := stale(c, rec); err != nil {
			return nil, err
		}
		if k := rec.Spec.Runtime.Kube; k == nil || k.Namespace != r.Namespace || k.Kind != r.Kind || k.Name != r.Name {
			return nil, fault.User(fault.Conflict, "err.detail.service.already_exists_and_is_not", map[string]string{"service": fmt.Sprint(p.Name), "value": fmt.Sprint(label)}, "service %s already exists and is not %s", p.Name, label)
		}
		next.ID, next.Revision, next.Note, next.Monitor, next.Spec.Description, next.Spec.DependsOn = rec.ID, rec.Revision, rec.Note, rec.Monitor, rec.Spec.Description, rec.Spec.DependsOn
		next.Spec.Desired.Policy = rec.Spec.Desired.Policy
	}
	ks, o, observed, err := m.workload(c.Ctx, r)
	if err != nil {
		return nil, err
	}
	if observed.Key != "" {
		return nil, fault.User(fault.SafetyCheck, "err.detail.service.managed_register_observed_instead_adopting", map[string]string{"name": fmt.Sprint(label), "value": observed.Key}, "%s is managed by %s: register it (observed) instead of adopting it", label, observed.Key)
	}
	if r.UID != "" && r.UID != ks.UID {
		return nil, fault.User(fault.Conflict, "err.detail.service.is_now_not", map[string]string{"name": fmt.Sprint(label), "id": fmt.Sprint(ks.UID), "want": fmt.Sprint(r.UID)}, "%s is %s now, not %s", label, ks.UID, r.UID)
	}
	if err := m.unclaimed(c.Ctx, api.RuntimeRef{Kind: string(svc.RuntimeKube), Kube: &api.KubeRef{Namespace: ks.Namespace, Kind: ks.Kind, Name: ks.Name, UID: ks.UID}}, p.Name); err != nil {
		return nil, err
	}
	next.Spec.Runtime.Kube = &ks
	next.Spec.Desired.State = svc.RunStopped
	switch o.Phase {
	case "running", "starting", "degraded":
		next.Spec.Desired.State = svc.RunRunning
	}
	h, err := m.layout(c.Ctx)
	if err != nil {
		return nil, err
	}
	ops := h.ops()
	next.Spec.Normalize(svc.OriginAdopted, h.defaults())
	if err := checkSpec(next.Spec, svc.OriginAdopted, nil, ops); err != nil {
		return nil, err
	}
	preview := sha256hex.Sum([]byte(svc.Digest(next.Spec) + ":" + next.Spec.Desired.State + ":" + strconv.FormatInt(next.Revision, 10)))
	res, err := m.previewed(c, p, next, preview, label, event{api.EventServiceAdopted, p.Name, label})
	if err != nil || p.DryRun {
		return res, err
	}
	res.Text = api.Result("result.adopt.workload", "label", label, "name", p.Name, "phase", o.Phase)
	return res, nil
}

func scaled(rec svc.Record, replicas int) svc.Record {
	k := *rec.Spec.Runtime.Kube
	k.Replicas = replicas
	rec.Spec.Runtime.Kube = &k
	return rec
}
