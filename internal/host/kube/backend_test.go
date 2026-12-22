package kube

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakekube"
)

func TestParseYAMLKubectlStyle(t *testing.T) {
	text := "# written by kubectl\nclusters:\n- cluster:\n    server: \"https://127.0.0.1:6443\" # the API\n    certificate-authority-data: 'QUJD'\n  name: default\ncontexts:\n- context:\n    cluster: default\n    user: default\n  name: default\ncurrent-context: default\nkind: Config\npreferences: {}\nusers:\n- name: default\n  user:\n    token: abc#notacomment\n"
	var kc kubeconfig
	if err := parseConfig([]byte(text), &kc); err != nil {
		t.Fatal(err)
	}
	if kc.CurrentContext != "default" || len(kc.Clusters) != 1 || kc.Clusters[0].Cluster.Server != "https://127.0.0.1:6443" ||
		kc.Clusters[0].Cluster.CAData != "QUJD" || kc.Users[0].User.Token != "abc#notacomment" || kc.Contexts[0].Context.User != "default" {
		t.Fatalf("%+v", kc)
	}
	for _, bad := range []string{"a: &x 1\n", "a: |\n  text\n", "a: {b: 1}\n", "a: 1\n---\nb: 2\n", "a: 1\na: 2\n", "a:\n\t- b\n"} {
		if _, err := parseYAML(bad); err == nil {
			t.Errorf("parsed %q", bad)
		}
	}
	var js kubeconfig
	if err := parseConfig([]byte(`{"current-context":"c","clusters":[{"name":"x","cluster":{"server":"https://[::1]:1","insecure-skip-tls-verify":false}}]}`), &js); err != nil || js.Clusters[0].Cluster.Insecure != "false" {
		t.Fatalf("%v %+v", err, js)
	}
}

// config writes a kubeconfig with user stanza user and server server.
func config(t *testing.T, server, cluster, user string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config")
	text := "clusters:\n- name: c\n  cluster:\n    server: " + server + "\n" + cluster + "contexts:\n- name: x\n  context:\n    cluster: c\n    user: u\ncurrent-context: x\nusers:\n- name: u\n  user:\n" + user
	if err := os.WriteFile(p, []byte(text), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadRefuses(t *testing.T) {
	tok := "    token: t\n"
	for _, c := range []struct {
		name, server, cluster, user string
		mode                        os.FileMode
		remote                      bool
		kind                        error
	}{
		{"exec plugin", "https://127.0.0.1:6443", "", "    exec:\n      command: /bin/sh\n", 0o600, false, fault.SafetyCheck},
		{"auth provider", "https://127.0.0.1:6443", "", "    auth-provider:\n      name: gcp\n", 0o600, false, fault.SafetyCheck},
		{"insecure", "https://127.0.0.1:6443", "    insecure-skip-tls-verify: true\n", tok, 0o600, false, fault.SafetyCheck},
		{"group writable", "https://127.0.0.1:6443", "", tok, 0o620, false, fault.SafetyCheck},
		{"remote address", "https://203.0.113.5:6443", "", tok, 0o600, false, fault.SafetyCheck},
		{"remote name", "https://k8s.example.org:6443", "", tok, 0o600, false, fault.SafetyCheck},
		{"plain http", "http://127.0.0.1:8080", "", tok, 0o600, false, fault.Invalid},
		{"token file", "https://127.0.0.1:6443", "", "    tokenFile: /x\n", 0o600, false, fault.Unsupported},
		{"no credential", "https://127.0.0.1:6443", "", "    token: ''\n", 0o600, false, fault.Invalid},
	} {
		_, err := load(config(t, c.server, c.cluster, c.user, c.mode), c.remote)
		if !errors.Is(err, c.kind) {
			t.Errorf("%s: %v, want %v", c.name, err, c.kind)
		}
	}
	if _, err := load(config(t, "https://203.0.113.5:6443", "", tok, 0o600), true); err != nil {
		t.Fatalf("an allowed remote cluster: %v", err)
	}
	if _, err := load(config(t, "https://localhost:6443", "", tok, 0o600), false); err != nil {
		t.Fatalf("localhost: %v", err)
	}
}

func serve(t *testing.T, st fakekube.State) (*fakekube.Server, *Backend) {
	t.Helper()
	s, err := fakekube.Serve(filepath.Join(t.TempDir(), "kubeconfig"), st)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s, &Backend{Kubeconfig: s.Kubeconfig, Clock: clock.System{}}
}

func state() fakekube.State {
	at := time.Unix(1796112000, 0)
	tmpl := `{"metadata":{"labels":{"app":"web"}},"spec":{"containers":[{"name":"app","image":"web:1","env":[{"name":"PASSWORD","valueFrom":{"secretKeyRef":{"name":"web-secret","key":"p"}}}],"envFrom":[{"configMapRef":{"name":"web-config"}}]}]}}`
	return fakekube.State{
		Workloads: []fakekube.Workload{
			{Kind: "deployment", Namespace: "default", Name: "web", Replicas: 2, Template: json.RawMessage(tmpl), CPU: "250m", Memory: "64Mi",
				Logs: []fakekube.LogEntry{{At: at, Text: "listening"}, {At: at.Add(time.Second), Text: "ready"}}},
			{Kind: "deployment", Namespace: "default", Name: "api", Replicas: 1, Image: "api:1"},
			{Kind: "deployment", Namespace: "default", Name: "argo", Replicas: 1, Image: "argo:1", Annotations: map[string]string{ArgoTracking: "x"}},
			{Kind: "deployment", Namespace: "default", Name: "chart", Replicas: 1, Image: "chart:1", Labels: map[string]string{ManagedBy: "Helm"}},
			{Kind: "statefulset", Namespace: "data", Name: "db", Replicas: 1, Image: "db:1"},
			{Kind: "daemonset", Namespace: "default", Name: "agent", Image: "agent:1"},
			{Kind: "deployment", Namespace: "kube-system", Name: "coredns", Replicas: 1, Image: "coredns:1"},
		},
		HPAs:      []fakekube.HPA{{Namespace: "default", Name: "api-hpa", Kind: "Deployment", Target: "api", Min: 1, Max: 4}},
		Services:  []fakekube.Service{{Namespace: "default", Name: "web", Type: "ClusterIP", Selector: map[string]string{"app": "web"}, Port: 80}},
		Ingresses: []fakekube.Ingress{{Namespace: "default", Name: "web", Host: "web.example.org", Path: "/", Service: "web"}},
	}
}

func ref(kind, ns, name string, replicas int) spi.Ref {
	return spi.Ref{Kind: spi.RuntimeKube, Kube: &spi.KubeRef{Namespace: ns, Kind: kind, Name: name, UID: fakekube.UID(kind + "/" + ns + "/" + name), Replicas: replicas}}
}

func TestProbeDiscoverObserveDescribe(t *testing.T) {
	ctx := context.Background()
	_, b := serve(t, state())
	if st := b.Probe(ctx); st.State != spi.RuntimeReady || st.Version != "v1.31.0+fake" {
		t.Fatalf("%+v", st)
	}
	if st := (&Backend{Kubeconfig: filepath.Join(t.TempDir(), "none")}).Probe(ctx); st.State != spi.RuntimeNotInstalled || st.Reason.Key != "err.detail.kube.no_kubeconfig" || !strings.Contains(st.Reason.Args["paths"], "none") {
		t.Fatalf("a missing configured kubeconfig: %+v", st)
	}
	cands, err := b.Discover(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]spi.Candidate{}
	for _, c := range cands {
		got[c.Ref.Kube.Namespace+"/"+c.Ref.Kube.Name] = c
	}
	if len(got) != 6 || got["kube-system/coredns"].Ref.Kube != nil {
		t.Fatalf("candidates %v", got)
	}
	if got["default/argo"].Observed == "" || got["default/chart"].Observed != "" || got["default/web"].Observed != "" || got["default/web"].Ref.Kube.Replicas != 2 {
		t.Fatalf("GitOps markers: %+v", got)
	}
	b.Namespaces = []string{"data"}
	if cands, _ := b.Discover(ctx); len(cands) != 1 || cands[0].Ref.Kube.Name != "db" {
		t.Fatalf("allow list: %+v", cands)
	}
	b.Namespaces = nil
	o, err := b.Observe(ctx, ref("deployment", "default", "web", 2))
	if err != nil || !o.Present || o.Native.Kube.Replicas != 2 || o.Native.Kube.Ready != 2 || len(o.Native.Kube.Pods) != 2 || o.Native.Kube.Images[0] != "web:1" {
		t.Fatalf("%v %+v", err, o.Native.Kube)
	}
	c := b.Describe(ctx, spi.Ref{}, o)
	if c.Ops[spi.ActStart].OK || !c.Ops[spi.ActStop].OK || !c.Ops[spi.ActRestart].OK || c.Ops[spi.ActEnable].OK || !c.Ext[extScale].OK || !c.Ext[extRollback].OK {
		t.Fatalf("web: %+v", c)
	}
	for _, x := range []struct {
		r    spi.Ref
		want string
	}{{ref("daemonset", "default", "agent", 0), "DaemonSet"}, {ref("deployment", "default", "api", 1), "api-hpa"}} {
		o, err := b.Observe(ctx, x.r)
		if err != nil {
			t.Fatal(err)
		}
		c := b.Describe(ctx, x.r, o)
		if c.Ops[spi.ActStop].OK || c.Ops[spi.ActStop].Reason.Key == "" || (x.want == "DaemonSet" && c.Ops[spi.ActStop].Reason.Key != NoReplicas) || (x.want == "api-hpa" && c.Ops[spi.ActStop].Reason.Args["hpa"] != "api-hpa") || c.Ext[extScale].OK {
			t.Fatalf("%s: %+v", x.r.Kube.Name, c)
		}
	}
	o, _ = b.Observe(ctx, ref("statefulset", "data", "db", 1))
	if c := b.Describe(ctx, spi.Ref{}, o); !c.Ext[extScale].OK || c.Ext[extRollback].OK {
		t.Fatalf("db: %+v", c)
	}
	o, err = b.Observe(ctx, spi.Ref{Kind: spi.RuntimeKube, Kube: &spi.KubeRef{Namespace: "default", Kind: "deployment", Name: "web", UID: fakekube.UID("old")}})
	if err != nil || o.Present || o.Replaced != fakekube.UID("deployment/default/web") {
		t.Fatalf("another object of the name: %v %+v", err, o)
	}
	if o, err := b.Observe(ctx, ref("deployment", "default", "gone", 1)); err != nil || o.Present {
		t.Fatalf("gone: %v %+v", err, o)
	}
}

func TestActScaleRestartRollback(t *testing.T) {
	ctx := context.Background()
	s, b := serve(t, state())
	web := ref("deployment", "default", "web", 3)
	if err := b.Act(ctx, web, spi.ActStop); err != nil {
		t.Fatal(err)
	}
	if o, _ := b.Observe(ctx, web); o.Native.Kube.Replicas != 0 || len(o.Native.Kube.Pods) != 0 {
		t.Fatalf("after stop: %+v", o.Native.Kube)
	}
	if err := b.Act(ctx, web, spi.ActStart); err != nil {
		t.Fatal(err)
	}
	if o, _ := b.Observe(ctx, web); o.Native.Kube.Replicas != 3 {
		t.Fatalf("start restores the reference's replicas: %+v", o.Native.Kube)
	}
	if err := b.Act(ctx, ref("daemonset", "default", "agent", 0), spi.ActStop); !errors.Is(err, fault.Unsupported) {
		t.Fatalf("daemon set stop: %v", err)
	}
	p, _ := json.Marshal(scaleParams{Name: "web", Replicas: 5})
	undo, err := b.ExtUndoOf(ctx, &web, extScale, p)
	if err != nil || string(undo) != `{"name":"","replicas":3}` {
		t.Fatalf("%v %s", err, undo)
	}
	if _, err := b.ExtAct(ctx, &web, extScale, p); err != nil {
		t.Fatal(err)
	}
	if o, _ := b.Observe(ctx, web); o.Native.Kube.Replicas != 5 {
		t.Fatalf("scale: %+v", o.Native.Kube)
	}
	if err := b.ExtUndo(ctx, &web, extScale, undo); err != nil {
		t.Fatal(err)
	}
	if o, _ := b.Observe(ctx, web); o.Native.Kube.Replicas != 3 {
		t.Fatalf("scale undone: %+v", o.Native.Kube)
	}
	if err := b.Act(ctx, web, spi.ActRestart); err != nil {
		t.Fatal(err)
	}
	h, err := b.ExtRead(ctx, &web, extHistory, []byte(`{"name":"web"}`))
	if err != nil {
		t.Fatal(err)
	}
	var hist struct {
		Revisions []struct {
			Revision int64
			Current  bool
		}
	}
	_ = json.Unmarshal(h, &hist)
	if len(hist.Revisions) != 2 || hist.Revisions[0].Revision != 2 || !hist.Revisions[0].Current {
		t.Fatalf("history after a restart: %s", h)
	}
	back, _ := json.Marshal(rollbackParams{Name: "web", Revision: 1})
	if done, _ := b.ExtDone(ctx, &web, extRollback, back); done {
		t.Fatal("rolled back before the act")
	}
	if _, err := b.ExtAct(ctx, &web, extRollback, back); err != nil {
		t.Fatal(err)
	}
	if done, err := b.ExtDone(ctx, &web, extRollback, back); err != nil || !done {
		t.Fatalf("rollback not done: %v", err)
	}
	if w := s.State().Workloads[0]; strings.Contains(string(w.Template), RestartedAt) {
		t.Fatalf("the rollback kept the restart stamp: %s", w.Template)
	}
	h, _ = b.ExtRead(ctx, &web, extHistory, []byte(`{"name":"web"}`))
	_ = json.Unmarshal(h, &hist)
	if len(hist.Revisions) != 2 || hist.Revisions[0].Revision != 3 {
		t.Fatalf("history after the rollback: %s", h)
	}
	if _, err := b.ExtAct(ctx, &web, extRollback, back); !errors.Is(err, fault.Conflict) {
		t.Fatalf("rollback to the running revision: %v", err)
	}
	db := ref("statefulset", "data", "db", 1)
	if _, err := b.ExtAct(ctx, &db, extRollback, back); !errors.Is(err, fault.Unsupported) {
		t.Fatalf("statefulset rollback: %v", err)
	}
}

func TestReadsLogsStats(t *testing.T) {
	ctx := context.Background()
	s, b := serve(t, state())
	web := ref("deployment", "default", "web", 2)
	raw, err := b.ExtRead(ctx, &web, extRelated, []byte(`{"name":"web"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"services":[{"name":"web","detail":"ClusterIP 80/TCP"}]`, "web.example.org/ → web", `"secrets":[{"name":"web-secret","detail":"env PASSWORD (app)"}]`, "web-config"} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("related %s lacks %s", raw, want)
		}
	}
	api := ref("deployment", "default", "api", 1)
	if raw, _ := b.ExtRead(ctx, &api, extHPA, []byte(`{"name":"api"}`)); !strings.Contains(string(raw), `"name":"api-hpa","min":1,"max":4`) {
		t.Fatalf("hpa %s", raw)
	}
	if raw, _ := b.ExtRead(ctx, &web, extPods, []byte(`{"name":"web"}`)); strings.Count(string(raw), `"ready":true`) != 2 {
		t.Fatalf("pods %s", raw)
	}
	ch, err := b.Logs(ctx, web, spi.LogQuery{Tail: 1})
	if err != nil || len(ch.Lines) != 2 || !strings.HasSuffix(ch.Lines[0].Text, ": ready") || ch.Cursor == "" {
		t.Fatalf("tail: %v %+v", err, ch)
	}
	s.Update("deployment", "default", "web", func(w *fakekube.Workload) {
		w.Logs = append(w.Logs, fakekube.LogEntry{At: time.Unix(1796112000, 0).Add(1500 * time.Millisecond), Text: "later"})
	})
	next, err := b.Logs(ctx, web, spi.LogQuery{Cursor: ch.Cursor})
	if err != nil || len(next.Lines) != 2 || !strings.HasSuffix(next.Lines[0].Text, ": later") {
		t.Fatalf("follow: %v %+v", err, next)
	}
	if again, _ := b.Logs(ctx, web, spi.LogQuery{Cursor: next.Cursor}); len(again.Lines) != 0 || again.Cursor != next.Cursor {
		t.Fatalf("nothing new: %+v", again)
	}
	sm, err := b.Stats(ctx, web)
	if err != nil || sm.CPURate != 500_000_000 || sm.MemBytes != 128<<20 || sm.CPUNanos != -1 {
		t.Fatalf("stats: %v %+v", err, sm)
	}
	st := s.State()
	st.NoMetrics = true
	s.Set(st)
	if _, err := b.Stats(ctx, web); !errors.Is(err, fault.Unsupported) {
		t.Fatalf("no metrics API: %v", err)
	}
	if q, ok := Quantity("1.5Gi"); !ok || q != 1.5*(1<<30) {
		t.Fatal(q)
	}
}

func TestWatchAndGone(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, b := serve(t, state())
	ch, err := b.Watch(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for s.Watches() < 3 {
		time.Sleep(10 * time.Millisecond)
	}
	s.Update("deployment", "default", "web", func(w *fakekube.Workload) { w.Replicas = 4 })
	s.Update("deployment", "kube-system", "coredns", func(w *fakekube.Workload) { w.Replicas = 2 })
	s.Update("statefulset", "data", "db", func(w *fakekube.Workload) { w.Replicas = 2 })
	var names []string
	for len(names) < 2 {
		r := <-ch
		names = append(names, r.Kube.Name)
	}
	sort.Strings(names)
	if strings.Join(names, ",") != "db,web" {
		t.Fatalf("changes %v", names)
	}
	s.ExpireWatches()
	for range ch {
	}
	st := state()
	st.GoneOnce = true
	s2, b2 := serve(t, st)
	ch2, err := b2.Watch(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for range ch2 {
	}
	if ch3, err := b2.Watch(ctx); err != nil {
		t.Fatal(err)
	} else {
		for s2.Watches() < 3 {
			time.Sleep(10 * time.Millisecond)
		}
		s2.Update("daemonset", "default", "agent", func(w *fakekube.Workload) { w.Image = "agent:2" })
		if r := <-ch3; r.Kube.Name != "agent" {
			t.Fatalf("after resubscribing: %+v", r.Kube)
		}
	}
}
