//go:build harness

package acceptance

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakekube"
)

// The harness has no cluster: airctl-fakekube.service serves a fake
// Kubernetes API on loopback from a state file and writes the kubeconfig
// the host agent is configured with (runtimes.kube.kubeconfig, namespaces
// default and team).
const (
	kubeconfigFile = "/etc/airctl-test/kubeconfig"
	kubeStateFile  = "/etc/airctl-test/kube-state.json"
	kubeUnit       = "airctl-fakekube.service"
	kubeUnitFile   = "/etc/systemd/system/" + kubeUnit
	kubeAddr       = "127.0.0.1:16443"
	fakeKube       = "/usr/local/sbin/airctl-fakekube"
)

var kubeNamespaces = []string{"default", "team"}

// kubeReady (re)starts the fake cluster on a fresh state: a deployment
// web, one an autoscaler drives, one Argo CD manages, one outside the
// allowed namespaces and a system one; waits until the runtime is ready.
func kubeReady(t *testing.T) {
	t.Helper()
	at := time.Unix(1796112000, 0)
	tmpl := `{"metadata":{"labels":{"app":"web"}},"spec":{"containers":[{"name":"app","image":"web:1"}]}}`
	st := fakekube.State{
		Workloads: []fakekube.Workload{
			{Kind: "deployment", Namespace: "default", Name: "web", Replicas: 2, Template: json.RawMessage(tmpl), CPU: "100m", Memory: "32Mi",
				Logs: []fakekube.LogEntry{{At: at, Text: "listening"}, {At: at.Add(time.Second), Text: "token=hunter2"}}},
			{Kind: "deployment", Namespace: "default", Name: "api", Replicas: 1, Image: "api:1"},
			{Kind: "deployment", Namespace: "default", Name: "argo", Replicas: 1, Image: "argo:1", Annotations: map[string]string{"argocd.argoproj.io/tracking-id": "x"}},
			{Kind: "deployment", Namespace: "other", Name: "elsewhere", Replicas: 1, Image: "x:1"},
			{Kind: "deployment", Namespace: "kube-system", Name: "coredns", Replicas: 1, Image: "coredns:1"},
		},
		HPAs: []fakekube.HPA{{Namespace: "default", Name: "api-hpa", Kind: "Deployment", Target: "api", Min: 1, Max: 4}},
	}
	b, _ := json.Marshal(st)
	must("mkdir", "-p", "/etc/airctl-test")
	if err := os.WriteFile(kubeStateFile, b, 0o644); err != nil {
		t.Fatal(err)
	}
	unit := "[Unit]\nDescription=fake Kubernetes API (airctl harness)\n[Service]\nExecStart=" + fakeKube +
		" --addr " + kubeAddr + " --kubeconfig " + kubeconfigFile + " --state " + kubeStateFile + "\n"
	if err := os.WriteFile(kubeUnitFile, []byte(unit), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := units(t).DaemonReload(ctx); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(kubeconfigFile)
	if _, err := units(t).Restart(ctx, kubeUnit); err != nil {
		t.Fatal(err)
	}
	var st2 api.RuntimeStatus
	waitOr(t, "kube ready", func() bool { st2 = kubeRuntime(t); return st2.State == "ready" },
		func() string { return st2.State + ": " + st2.Reason.Key })
}

// kubeDown stops the fake cluster and removes its kubeconfig: the
// runtime is not installed again.
func kubeDown(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	_, _ = units(t).Stop(ctx, kubeUnit)
	_ = os.Remove(kubeUnitFile)
	_ = os.Remove(kubeconfigFile)
	_ = units(t).DaemonReload(ctx)
}

func kubeRuntime(t *testing.T) api.RuntimeStatus {
	t.Helper()
	return decode[api.RuntimeListResult](t, ok(t, "bob", "runtime", "list")).Runtimes["kube"]
}

// K-1: the kube runtime on the real daemon: not installed without a
// kubeconfig, ready with the fake cluster; a kubeconfig that runs a
// program for credentials or names a remote server is refused
// (unreachable); the candidates hold the allowed namespaces only and
// mark a GitOps workload observed, which can be registered, not adopted.
func TestK_KubeRuntime(t *testing.T) {
	defer kubeDown(t)
	if st := kubeRuntime(t); st.State != "not_installed" || st.Reason.Key != "err.detail.kube.no_kubeconfig" || !strings.Contains(st.Reason.Args["paths"], kubeconfigFile) {
		t.Fatalf("no cluster: %+v", st)
	}
	kubeReady(t)
	cands := decode[api.CandidatesResult](t, ok(t, "adm1", "service", "candidates"))
	seen := map[string]string{}
	for _, c := range cands.Candidates {
		if c.Ref.Kube != nil {
			seen[c.Ref.Kube.Namespace+"/"+c.Ref.Kube.Name] = c.Observed.Key
		}
	}
	if _, ok := seen["default/web"]; !ok || seen["default/argo"] != "result.candidate.observed.argo" {
		t.Fatalf("candidates: %+v", seen)
	}
	if _, ok := seen["other/elsewhere"]; ok {
		t.Fatalf("a namespace outside the allow list: %+v", seen)
	}
	if _, ok := seen["kube-system/coredns"]; ok {
		t.Fatalf("a system namespace: %+v", seen)
	}
	deny(t, api.CodeSafetyCheck, "adm1", "service", "adopt", "--workload", "default/deployment/argo", "--name", "kargo", "--yes")
	ok(t, "adm1", "service", "register", "kargo", "--workload", "default/deployment/argo", "--yes")
	defer q("service", "delete", "kargo")
	deny(t, api.CodeConflict, "adm1", "service", "stop", "kargo", "--yes")

	// the kubeconfig decides the cluster: exec credentials and remote
	// servers are refused
	good, err := os.ReadFile(kubeconfigFile)
	if err != nil {
		t.Fatal(err)
	}
	for what, cfg := range map[string]string{
		"exec":   strings.Replace(string(good), "  user:\n", "  user:\n    exec:\n      command: /bin/true\n", 1),
		"remote": strings.Replace(string(good), kubeAddr, "192.0.2.10:6443", 1),
	} {
		if err := os.WriteFile(kubeconfigFile, []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		var st api.RuntimeStatus
		waitOr(t, "kube refused ("+what+")", func() bool { st = kubeRuntime(t); return st.State == "unreachable" },
			func() string { return st.State + ": " + st.Reason.Key })
	}
	if err := os.WriteFile(kubeconfigFile, good, 0o600); err != nil {
		t.Fatal(err)
	}
	var st api.RuntimeStatus
	waitOr(t, "kube ready again", func() bool { st = kubeRuntime(t); return st.State == "ready" },
		func() string { return st.State + ": " + st.Reason.Key })
}

// K-2: a workload adopted as a service is stopped (scaled to zero) and
// started (its replicas restored) through plans that expect its UID;
// scale sets the replicas a start restores; an autoscaled workload is
// neither stopped nor scaled; logs are redacted; the watch ending with
// 410 Gone leaves the runtime working.
func TestK_KubeAdopt(t *testing.T) {
	defer kubeDown(t)
	kubeReady(t)
	adopt := []string{"service", "adopt", "--workload", "default/deployment/web", "--name", "kweb"}
	dry := decode[api.ServiceAdoptResult](t, ok(t, "adm1", append(adopt, "--dry-run")...))
	if k := dry.Spec.Runtime.Kube; k == nil || k.UID != fakekube.UID("deployment/default/web") || k.Replicas != 2 || dry.Spec.Desired.State != "running" {
		t.Fatalf("dry run: %+v", dry.Spec)
	}
	deny(t, api.CodeDenied, "bob", append(adopt, "--yes")...)
	ok(t, "adm1", append(adopt, "--yes")...)
	defer q("service", "delete", "kweb")
	replicas := func() int {
		info := serviceInfo(t, "kweb")
		if info.Native == nil || info.Native.Kube == nil {
			t.Fatalf("no workload: %+v", info)
		}
		return info.Native.Kube.Replicas
	}
	if info := serviceInfo(t, "kweb"); info.Origin != "adopted" || info.Runtime != "kube" || info.Phase != "running" || replicas() != 2 {
		t.Fatalf("adopted: %+v", info)
	}
	ok(t, "adm1", "service", "stop", "kweb", "--yes")
	if info := serviceInfo(t, "kweb"); info.Phase != "stopped" || replicas() != 0 {
		t.Fatalf("stopped: %+v", info)
	}
	ok(t, "adm1", "service", "start", "kweb", "--yes")
	if replicas() != 2 {
		t.Fatalf("started: %d replicas", replicas())
	}
	deny(t, api.CodeInvalid, "adm1", "service", "ext", "kube", "scale", "kweb", "--params", `{"replicas":0}`, "--yes")
	ok(t, "adm1", "service", "ext", "kube", "scale", "kweb", "--params", `{"replicas":3}`, "--yes")
	ok(t, "adm1", "service", "stop", "kweb", "--yes")
	ok(t, "adm1", "service", "start", "kweb", "--yes")
	if replicas() != 3 {
		t.Fatalf("start after scale: %d replicas", replicas())
	}
	ok(t, "adm1", "service", "restart", "kweb", "--yes")
	hist := decode[api.ExtKubeHistoryResult](t, ok(t, "bob", "service", "ext", "kube", "history", "kweb"))
	if len(hist.Revisions) < 2 {
		t.Fatalf("history after restart: %+v", hist)
	}
	logs := decode[api.LogsResult](t, ok(t, "bob", "service", "logs", "kweb"))
	if len(logs.Lines) == 0 || strings.Contains(logs.Lines[len(logs.Lines)-1].Text, "hunter2") {
		t.Fatalf("logs: %+v", logs)
	}

	ok(t, "adm1", "service", "adopt", "--workload", "default/deployment/api", "--name", "kapi", "--yes")
	defer q("service", "delete", "kapi")
	deny(t, api.CodeUnsupported, "adm1", "service", "stop", "kapi", "--yes")
	deny(t, api.CodeUnsupported, "adm1", "service", "ext", "kube", "scale", "kapi", "--params", `{"replicas":2}`, "--yes")

	// every open watch ends with 410 Gone: the host agent lists again
	st, err := units(t).Status(context.Background(), kubeUnit)
	if err != nil || st.MainPID == 0 {
		t.Fatalf("%s: %+v %v", kubeUnit, st, err)
	}
	if err := syscall.Kill(int(st.MainPID), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	ok(t, "adm1", "service", "stop", "kweb", "--yes")
	if rt := kubeRuntime(t); rt.State != "ready" || replicas() != 0 {
		t.Fatalf("after 410: %+v", rt)
	}
}
