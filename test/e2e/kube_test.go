package e2e_test

import (
	"encoding/json"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"slices"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/host/kube"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakekube"
)

// kubeState is a cluster with a deployment, one an autoscaler drives, one
// Argo CD manages, a daemon set and a system deployment.
func kubeState() fakekube.State {
	tmpl := `{"metadata":{"labels":{"app":"web"}},"spec":{"containers":[{"name":"app","image":"web:1"}]}}`
	return fakekube.State{
		Workloads: []fakekube.Workload{
			{Kind: "deployment", Namespace: "default", Name: "web", Replicas: 2, Template: json.RawMessage(tmpl), CPU: "250m", Memory: "64Mi"},
			{Kind: "deployment", Namespace: "default", Name: "api", Replicas: 1, Image: "api:1"},
			{Kind: "deployment", Namespace: "default", Name: "argo", Replicas: 1, Image: "argo:1", Annotations: map[string]string{kube.ArgoTracking: "x"}},
			{Kind: "daemonset", Namespace: "default", Name: "agent", Image: "agent:1"},
			{Kind: "deployment", Namespace: "kube-system", Name: "coredns", Replicas: 1, Image: "coredns:1"},
		},
		HPAs:     []fakekube.HPA{{Namespace: "default", Name: "api-hpa", Kind: "Deployment", Target: "api", Min: 1, Max: 4}},
		Services: []fakekube.Service{{Namespace: "default", Name: "web", Type: "ClusterIP", Selector: map[string]string{"app": "web"}, Port: 80}},
	}
}

func kubeOp(name string) api.Op { return api.Op("service.ext.kube." + name) }

func workloadRef(kind, name string) *api.KubeRef {
	return &api.KubeRef{Namespace: "default", Kind: kind, Name: name}
}

func adoptWorkload(t *testing.T, w *world.World, kind, name string) api.ServiceAdoptResult {
	t.Helper()
	p := api.ServiceAdoptParams{Source: "workload", Ref: api.RuntimeRef{Kind: "kube", Kube: workloadRef(kind, name)}, Name: name, DryRun: true}
	var dry, res api.ServiceAdoptResult
	w.Must("alice", api.OpServiceAdopt, p, &dry)
	p.DryRun, p.Preview = false, dry.Preview
	w.Must("alice", api.OpServiceAdopt, p, &res)
	return res
}

func replicasOf(w *world.World, kind, name string) int {
	for _, x := range w.Kube.State().Workloads {
		if x.Kind == kind && x.Name == name {
			return x.Replicas
		}
	}
	return -1
}

// The kube runtime is not installed until a kubeconfig is there, then
// ready with the server's version; the candidates leave the system
// namespaces out and mark a workload a GitOps tool manages as observed.
func TestKubeRuntimeAndCandidates(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	var r api.RuntimeListResult
	w.Must("bob", api.OpRuntimeList, api.Empty{}, &r)
	if st := r.Runtimes["kube"]; st.State != "not_installed" {
		t.Fatalf("no kubeconfig: %+v", st)
	}
	w.StartKube(kubeState())
	w.Must("bob", api.OpRuntimeList, api.Empty{}, &r)
	if st := r.Runtimes["kube"]; st.State != "ready" || !strings.Contains(st.Version, "fake") {
		t.Fatalf("cluster: %+v", st)
	}
	var cands api.CandidatesResult
	w.Must("alice", api.OpServiceCandidates, api.Empty{}, &cands)
	find := func(name string) *api.Candidate {
		i := slices.IndexFunc(cands.Candidates, func(c api.Candidate) bool { return c.Ref.Kube != nil && c.Ref.Kube.Name == name })
		if i < 0 {
			return nil
		}
		return &cands.Candidates[i]
	}
	if c := find("web"); c == nil || c.Source != "workload" || c.Ref.Kube.UID != fakekube.UID("deployment/default/web") || c.Observed.Key != "" {
		t.Fatalf("web candidate: %+v", c)
	}
	if c := find("argo"); c == nil || c.Observed.Key != "result.candidate.observed.argo" {
		t.Fatalf("argo candidate: %+v", c)
	}
	if find("coredns") != nil {
		t.Fatal("a system namespace's workload is a candidate")
	}
}

// A workload is adopted by namespace/kind/name: the run records its UID
// and replicas and the observed state; start, stop and restart act on it
// through plans that expect its UID; scale sets the replicas a start
// restores; a GitOps workload can only be registered; an autoscaled one
// is neither started, stopped nor scaled; a daemon set is not scaled.
func TestKubeAdoptLifecycle(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	s := w.StartKube(kubeState())
	argo := api.ServiceAdoptParams{Source: "workload", Ref: api.RuntimeRef{Kind: "kube", Kube: workloadRef("deployment", "argo")}, Name: "argo", DryRun: true}
	if err := w.As("alice", api.OpServiceAdopt, argo, nil); world.Code(err) != api.CodeSafetyCheck {
		t.Fatalf("adopt of a GitOps workload: %v", err)
	}
	w.Must("alice", api.OpServiceRegister, api.ServiceRegisterParams{Name: "argo", Ref: argo.Ref}, nil)
	if err := w.As("alice", api.OpServiceStop, api.NameParams{Name: "argo"}, nil); err == nil {
		t.Fatal("stop of a registration succeeded")
	}

	res := adoptWorkload(t, w, "deployment", "web")
	if k := res.Spec.Runtime.Kube; k == nil || k.UID != fakekube.UID("deployment/default/web") || k.Replicas != 2 || res.Spec.Desired.State != "running" {
		t.Fatalf("adopt: %+v", res.Spec)
	}
	var info api.ServiceInfo
	w.Must("alice", api.OpServiceStatus, api.NameParams{Name: "web"}, &info)
	if info.Runtime != "kube" || info.Phase != "running" || info.Native == nil || info.Native.Kube == nil || info.Native.Kube.Replicas != 2 {
		t.Fatalf("status: %+v", info)
	}
	if d := drift(t, w, "web"); len(d) != 0 {
		t.Fatalf("adopted workload drifted: %+v", d)
	}
	for op, code := range map[api.Op]api.Code{api.OpServiceReload: api.CodeUnsupported, api.OpServiceEnable: api.CodeUnsupported} {
		if err := w.As("alice", op, api.NameParams{Name: "web"}, nil); world.Code(err) != code {
			t.Errorf("%s of a workload: %v", op, err)
		}
	}
	w.Must("alice", api.OpServiceStop, api.NameParams{Name: "web"}, nil)
	if n := replicasOf(w, "deployment", "web"); n != 0 {
		t.Fatalf("stop left %d replicas", n)
	}
	w.Must("alice", api.OpServiceStart, api.NameParams{Name: "web"}, nil)
	if n := replicasOf(w, "deployment", "web"); n != 2 {
		t.Fatalf("start restored %d replicas", n)
	}
	if err := w.As("alice", kubeOp(api.ExtKubeScale), api.ExtKubeScaleParams{Name: "web", Replicas: 0}, nil); world.Code(err) != api.CodeInvalid {
		t.Fatalf("scale to zero: %v", err)
	}
	w.Must("alice", kubeOp(api.ExtKubeScale), api.ExtKubeScaleParams{Name: "web", Replicas: 3}, nil)
	var show api.ServiceShowResult
	w.Must("alice", api.OpServiceShow, api.NameParams{Name: "web"}, &show)
	if n := replicasOf(w, "deployment", "web"); n != 3 || show.Spec.Runtime.Kube.Replicas != 3 {
		t.Fatalf("scale: %d replicas, recorded %+v", n, show.Spec.Runtime.Kube)
	}
	w.Must("alice", api.OpServiceStop, api.NameParams{Name: "web"}, nil)
	w.Must("alice", api.OpServiceStart, api.NameParams{Name: "web"}, nil)
	if n := replicasOf(w, "deployment", "web"); n != 3 {
		t.Fatalf("start after scale restored %d replicas", n)
	}
	w.Must("alice", api.OpServiceRestart, api.NameParams{Name: "web"}, nil)
	if tm := string(s.State().Workloads[0].Template); !strings.Contains(tm, kube.RestartedAt) {
		t.Fatalf("restart stamped nothing: %s", tm)
	}

	// the restart made a revision (newest first); rollout.undo (admin) goes back to the first
	var hist api.ExtKubeHistoryResult
	w.Must("bob", kubeOp(api.ExtKubeHistory), api.ExtServiceParams{Name: "web"}, &hist)
	if len(hist.Revisions) < 2 || !hist.Revisions[0].Current {
		t.Fatalf("history: %+v", hist)
	}
	first := hist.Revisions[len(hist.Revisions)-1].Revision
	if err := w.As("bob", kubeOp(api.ExtKubeRollback), api.ExtKubeRollbackParams{Name: "web", Revision: first}, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("non-admin rollout.undo: %v", err)
	}
	w.Must("alice", kubeOp(api.ExtKubeRollback), api.ExtKubeRollbackParams{Name: "web", Revision: first}, nil)
	if tm := string(s.State().Workloads[0].Template); strings.Contains(tm, kube.RestartedAt) {
		t.Fatalf("rollout.undo kept the restart stamp: %s", tm)
	}

	// a plan expecting another workload is refused whole
	key := "ctl:kube-expect"
	plan := api.Plan{RequestID: "req-" + key, Key: key, Subject: "kube", Steps: []api.Step{
		{Intent: api.IntentServiceStop, Target: "web", Expect: fakekube.UID("other")}}}
	if err := w.Daemon(api.OpPlanApply, plan, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("a plan expecting another workload: %v", err)
	}
	if n := replicasOf(w, "deployment", "web"); n != 3 {
		t.Fatalf("the refused plan left %d replicas", n)
	}

	adoptWorkload(t, w, "deployment", "api")
	for _, op := range []api.Op{api.OpServiceStop, api.OpServiceStart} {
		if err := w.As("alice", op, api.NameParams{Name: "api"}, nil); world.Code(err) != api.CodeUnsupported {
			t.Errorf("%s of an autoscaled workload: %v", op, err)
		}
	}
	if err := w.As("alice", kubeOp(api.ExtKubeScale), api.ExtKubeScaleParams{Name: "api", Replicas: 2}, nil); world.Code(err) != api.CodeUnsupported {
		t.Fatalf("scale of an autoscaled workload: %v", err)
	}
	var hpa api.ExtKubeHPAResult
	w.Must("bob", kubeOp(api.ExtKubeHPA), api.ExtServiceParams{Name: "api"}, &hpa)
	adoptWorkload(t, w, "daemonset", "agent")
	if err := w.As("alice", kubeOp(api.ExtKubeScale), api.ExtKubeScaleParams{Name: "agent", Replicas: 2}, nil); world.Code(err) != api.CodeUnsupported {
		t.Fatalf("scale of a daemon set: %v", err)
	}
	var pods api.ExtKubePodsResult
	w.Must("bob", kubeOp(api.ExtKubePods), api.ExtServiceParams{Name: "web"}, &pods)
	var rel api.ExtKubeRelatedResult
	w.Must("bob", kubeOp(api.ExtKubeRelated), api.ExtServiceParams{Name: "web"}, &rel)

	// delete releases the workload
	w.Must("alice", api.OpServiceDelete, api.NameParams{Name: "web"}, nil)
	if n := replicasOf(w, "deployment", "web"); n != 3 {
		t.Fatalf("delete touched the workload: %d replicas", n)
	}
}

// Drift of an adopted workload: replicas changed outside airctl are
// reported; scaled to zero outside airctl is a start an admin may apply;
// a workload created anew under the same name is identity drift until it
// is adopted again, which binds the new UID.
func TestKubeDrift(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	s := w.StartKube(kubeState())
	adoptWorkload(t, w, "deployment", "web")
	s.Update("deployment", "default", "web", func(x *fakekube.Workload) { x.Replicas = 5 })
	if d := drift(t, w, "web"); len(d) != 1 || d[0].Field != "replicas" {
		t.Fatalf("scaled outside airctl: %+v", d)
	}
	s.Update("deployment", "default", "web", func(x *fakekube.Workload) { x.Replicas = 0 })
	if d := drift(t, w, "web"); len(d) != 1 || d[0].Field != "state" || d[0].Action != "start" {
		t.Fatalf("scaled to zero outside airctl: %+v", d)
	}
	s.Update("deployment", "default", "web", func(x *fakekube.Workload) { x.Replicas, x.UID = 2, fakekube.UID("again") })
	if d := drift(t, w, "web"); len(d) != 1 || d[0].Field != "workload.id" {
		t.Fatalf("created anew: %+v", d)
	}
	if err := w.As("alice", api.OpServiceStop, api.NameParams{Name: "web"}, nil); err == nil {
		t.Fatal("stop of a workload created anew succeeded")
	}
	res := adoptWorkload(t, w, "deployment", "web")
	if res.Spec.Runtime.Kube.UID != fakekube.UID("again") || len(drift(t, w, "web")) != 0 {
		t.Fatalf("adopted again: %+v %+v", res.Spec.Runtime.Kube, drift(t, w, "web"))
	}
}
