package kube

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Backend implements spi.Backend, spi.Stats, spi.Watcher and
// spi.Extension over the cluster's REST API: a Deployment, StatefulSet
// or DaemonSet is a service; start and stop set a Deployment's or
// StatefulSet's replicas (its scale subresource), restart is kubectl's
// rollout restart (the restartedAt annotation of its pod template).
type Backend struct {
	// Kubeconfig is the host agent configuration's runtimes.kube.kubeconfig
	// ("" = the first of Kubeconfigs that exists).
	Kubeconfig string
	// Namespaces is the allow list (runtimes.kube.namespaces; empty =
	// every namespace but SystemNamespaces).
	Namespaces []string
	// AllowRemote lets the configured kubeconfig name a cluster on
	// another machine (runtimes.kube.allow_remote).
	AllowRemote bool
	Clock       clock.Clock
	Log         *slog.Logger

	mu     sync.Mutex
	key    string // the kubeconfig the client was made from: path and change time
	client *client
}

func (b *Backend) log() *slog.Logger {
	if b.Log != nil {
		return b.Log
	}
	return slog.Default()
}

var (
	_ spi.Backend   = (*Backend)(nil)
	_ spi.Stats     = (*Backend)(nil)
	_ spi.Watcher   = (*Backend)(nil)
	_ spi.Extension = (*Backend)(nil)
)

// SystemNamespaces are left out unless the allow list names them.
var SystemNamespaces = []string{"kube-system", "kube-public", "kube-node-lease"}

// Kinds are the workload kinds a service can be.
var Kinds = []string{spi.KubeDeployment, spi.KubeStatefulSet, spi.KubeDaemonSet}

// kindName is a kind as the API spells it.
var kindName = map[string]string{spi.KubeDeployment: "Deployment", spi.KubeStatefulSet: "StatefulSet", spi.KubeDaemonSet: "DaemonSet"}

func (b *Backend) Kind() spi.RuntimeKind { return spi.RuntimeKube }

// path is the kubeconfig in use ("" = none found).
func (b *Backend) path() string {
	for _, p := range b.kubeconfigs() {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// kubeconfigs are the files path looks at: the configured one, else
// Kubeconfigs.
func (b *Backend) kubeconfigs() []string {
	if b.Kubeconfig != "" {
		return []string{b.Kubeconfig}
	}
	return Kubeconfigs
}

// api is the client of the kubeconfig in use, made again when the file
// changed.
func (b *Backend) api() (*client, error) {
	p := b.path()
	if p == "" {
		return nil, fault.User(fault.Unsupported, "err.detail.kube.kubeconfig_set_runtimes_kube_kubeconfig", map[string]string{"value": fmt.Sprint(strings.Join(Kubeconfigs, ", "))}, "no kubeconfig at %s; set runtimes.kube.kubeconfig", strings.Join(Kubeconfigs, ", "))
	}
	fi, err := os.Stat(p)
	if err != nil {
		return nil, fault.User(fault.ServiceFailed, "err.detail.kube.kubeconfig", map[string]string{"kubeconfig": fmt.Sprint(p)}, "kubeconfig %s: %v", p, err)
	}
	key := p + "@" + fi.ModTime().String() + "/" + strconv.FormatInt(fi.Size(), 10)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.client != nil && b.key == key {
		return b.client, nil
	}
	cl, err := load(p, b.AllowRemote && b.Kubeconfig != "")
	if err != nil {
		return nil, err
	}
	b.client, b.key = newClient(cl), key
	return b.client, nil
}

// allowed reports whether the allow list admits namespace ns.
func (b *Backend) allowed(ns string) bool {
	if len(b.Namespaces) > 0 {
		return slices.Contains(b.Namespaces, ns)
	}
	return !slices.Contains(SystemNamespaces, ns)
}

// Probe: no kubeconfig is not installed; a kubeconfig airctl refuses or
// a server that does not answer is unreachable; else ready (the server's
// version). Kubernetes has no stopped state here: airctl does not run
// the cluster.
func (b *Backend) Probe(ctx context.Context) spi.RuntimeStatus {
	st := spi.RuntimeStatus{Kind: spi.RuntimeKube}
	p := b.path()
	if p == "" {
		st.State, st.Reason = spi.RuntimeNotInstalled, spi.Key("err.detail.kube.no_kubeconfig", "paths", strings.Join(b.kubeconfigs(), ", "))
		return st
	}
	c, err := b.api()
	if err != nil {
		st.State, st.Reason, st.Endpoint = spi.RuntimeUnreachable, spi.Key("err.detail.kube.unreachable", "detail", err.Error()), p
		return st
	}
	st.Endpoint = c.cl.Server.String() + " (context " + c.cl.Context + ")"
	var v struct {
		GitVersion string `json:"gitVersion"`
	}
	if err := c.get(ctx, "/version", &v); err != nil {
		st.State, st.Reason = spi.RuntimeUnreachable, spi.Key("err.detail.kube.unreachable", "detail", err.Error())
		return st
	}
	st.State, st.Version = spi.RuntimeReady, v.GitVersion
	return st
}

// workloadOf checks a reference names a workload.
func workloadOf(r spi.Ref) (spi.KubeRef, error) {
	if r.Kind != spi.RuntimeKube || r.Kube == nil || CheckRef(*r.Kube) != nil {
		return spi.KubeRef{}, fault.User(fault.Invalid, "err.detail.kube.not_a_kubernetes_workload_reference", nil, "not a kubernetes workload reference")
	}
	return *r.Kube, nil
}

// CheckRef validates a workload reference: a namespace and a name (DNS
// labels and subdomains), a kind airctl maps and a UID ("" in a request
// that names the workload only).
func CheckRef(k spi.KubeRef) error {
	if err := validate.KubeName(k.Namespace, "namespace"); err != nil {
		return err
	}
	if err := validate.KubeName(k.Name, "workload name"); err != nil {
		return err
	}
	if err := validate.KubeKind(k.Kind); err != nil {
		return err
	}
	if k.UID != "" {
		if err := validate.UID(k.UID); err != nil {
			return err
		}
	}
	if k.Replicas < 0 {
		return fault.User(fault.Invalid, "err.detail.host.replicas_below_zero", nil, "replicas below zero")
	}
	return nil
}

func workloadPath(ns, kind, name string) string {
	return appsAPI + "/namespaces/" + url.PathEscape(ns) + "/" + kind + "s/" + url.PathEscape(name)
}

// labels is a selector as the API's labelSelector parameter.
func labels(s selector) string {
	var parts []string
	for _, k := range sortedKeys(s.MatchLabels) {
		parts = append(parts, k+"="+s.MatchLabels[k])
	}
	for _, e := range s.MatchExpressions {
		switch e.Operator {
		case "In":
			parts = append(parts, e.Key+" in ("+strings.Join(e.Values, ",")+")")
		case "NotIn":
			parts = append(parts, e.Key+" notin ("+strings.Join(e.Values, ",")+")")
		case "Exists":
			parts = append(parts, e.Key)
		case "DoesNotExist":
			parts = append(parts, "!"+e.Key)
		}
	}
	return strings.Join(parts, ",")
}

func sortedKeys(m map[string]string) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// GitOps markers (plan-service-abstraction §1.5): only markers the
// tools' documentation confirms.
const (
	ArgoTracking = "argocd.argoproj.io/tracking-id"
	ManagedBy    = "app.kubernetes.io/managed-by"
)

// managedBy is the tool keeping a workload converged ("" = none) and
// whether Helm installed it (Helm does not converge: writes are allowed).
func managedBy(m meta) (string, bool) {
	if _, ok := m.Annotations[ArgoTracking]; ok {
		return "Argo CD (" + ArgoTracking + ")", false
	}
	v := m.Labels[ManagedBy]
	if strings.EqualFold(v, "helm") {
		return "", true
	}
	if v != "" {
		return v + " (" + ManagedBy + ")", false
	}
	return "", false
}

// replicas is what a workload's spec asks for: its replicas (default 1)
// or, for a daemon set, the nodes it should run on.
func replicas(kind string, w workload) int {
	if kind == spi.KubeDaemonSet {
		return w.Status.DesiredNumberScheduled
	}
	if w.Spec.Replicas == nil {
		return 1
	}
	return *w.Spec.Replicas
}

// Discover lists the Deployments, StatefulSets and DaemonSets of the
// allowed namespaces. One a GitOps tool keeps converged can only be
// registered (Observed): airctl's writes would be undone by it.
func (b *Backend) Discover(ctx context.Context) ([]spi.Candidate, error) {
	c, err := b.api()
	if err != nil {
		return nil, err
	}
	var out []spi.Candidate
	for _, kind := range Kinds {
		var list workloadList
		if err := c.get(ctx, appsAPI+"/"+kind+"s", &list); err != nil {
			return nil, err
		}
		for _, w := range list.Items {
			if !b.allowed(w.Metadata.Namespace) {
				continue
			}
			n := replicas(kind, w)
			ready := w.Status.ReadyReplicas
			if kind == spi.KubeDaemonSet {
				ready = w.Status.NumberReady
			}
			var images []string
			for _, ct := range w.template().Spec.Containers {
				images = append(images, ct.Image)
			}
			cand := spi.Candidate{Source: spi.SourceWorkload,
				Ref:     spi.Ref{Kind: spi.RuntimeKube, Kube: &spi.KubeRef{Namespace: w.Metadata.Namespace, Kind: kind, Name: w.Metadata.Name, UID: w.Metadata.UID, Replicas: n}},
				Summary: "result.candidate.summary.workload", SummaryArgs: map[string]string{"kind": kind, "namespace": w.Metadata.Namespace, "name": w.Metadata.Name, "ready": strconv.Itoa(ready), "replicas": strconv.Itoa(n), "images": strings.Join(images, ",")}}
			if _, argo := w.Metadata.Annotations[ArgoTracking]; argo {
				cand.Observed, cand.ObservedArgs = "result.candidate.observed.argo", map[string]string{"annotation": ArgoTracking}
			} else if by, helm := managedBy(w.Metadata); by != "" && !helm {
				cand.Observed, cand.ObservedArgs = "result.candidate.observed.managed_by", map[string]string{"name": w.Metadata.Labels[ManagedBy], "label": ManagedBy}
			}
			cand.Anchors = hostPaths(w)
			out = append(out, cand)
		}
	}
	return out, nil
}

// Observe reads the workload, its pods (its selector's) and the
// autoscaler targeting it. A workload of the name with another UID was
// deleted and created again: absent, Replaced its UID.
func (b *Backend) Observe(ctx context.Context, r spi.Ref) (spi.Observation, error) {
	k, err := workloadOf(r)
	if err != nil {
		return spi.Observation{}, err
	}
	c, err := b.api()
	if err != nil {
		return spi.Observation{}, err
	}
	var w workload
	if err := c.get(ctx, workloadPath(k.Namespace, k.Kind, k.Name), &w); err != nil {
		if fault.KindOf(err) == fault.NotFound {
			return spi.Observation{}, nil
		}
		return spi.Observation{}, err
	}
	if k.UID != "" && w.Metadata.UID != k.UID {
		return spi.Observation{Replaced: w.Metadata.UID}, nil
	}
	n, err := b.native(ctx, c, k.Kind, w)
	if err != nil {
		return spi.Observation{}, err
	}
	return spi.Observation{Present: true, Native: spi.Native{Kube: n}}, nil
}

// native is a workload as the SPI reports it.
func (b *Backend) native(ctx context.Context, c *client, kind string, w workload) (*spi.KubeNative, error) {
	n := &spi.KubeNative{UID: w.Metadata.UID, Namespace: w.Metadata.Namespace, Kind: kind, Name: w.Metadata.Name,
		Replicas: replicas(kind, w), Ready: w.Status.ReadyReplicas, Updated: w.Status.UpdatedReplicas, Available: w.Status.AvailableReplicas,
		Generation: w.Metadata.Generation, ObservedGeneration: w.Status.ObservedGeneration, Selector: labels(w.Spec.Selector),
		Labels: w.Metadata.Labels, Images: []string{}, Pods: []spi.KubePod{}, HostPaths: []string{}}
	if kind == spi.KubeDaemonSet {
		n.Ready, n.Updated, n.Available = w.Status.NumberReady, w.Status.UpdatedNumberScheduled, w.Status.NumberAvailable
	}
	n.ManagedBy, n.Helm = managedBy(w.Metadata)
	t := w.template()
	for _, ct := range t.Spec.Containers {
		n.Images = append(n.Images, ct.Image)
	}
	n.HostPaths = append(n.HostPaths, hostPaths(w)...)
	pods, err := b.pods(ctx, c, w.Metadata.Namespace, n.Selector)
	if err != nil {
		return nil, err
	}
	for _, p := range pods {
		kp := spi.KubePod{Name: p.Metadata.Name, UID: p.Metadata.UID, Phase: p.Status.Phase, Node: p.Spec.NodeName, IP: p.Status.PodIP, StartedAt: p.Status.StartTime,
			Ready: len(p.Status.ContainerStatuses) > 0}
		for _, cs := range p.Status.ContainerStatuses {
			kp.Ready = kp.Ready && cs.Ready
			kp.Restarts += cs.RestartCount
			if id := stripContainerIDScheme(cs.ContainerID); id != "" {
				kp.ContainerIDs = append(kp.ContainerIDs, id)
			}
			if cs.State.Waiting != nil && kp.Waiting == "" {
				kp.Waiting = cs.State.Waiting.Reason
			}
		}
		n.Pods = append(n.Pods, kp)
	}
	var hs hpaList
	if err := c.get(ctx, autoscaleAPI+"/namespaces/"+url.PathEscape(w.Metadata.Namespace)+"/horizontalpodautoscalers", &hs); err != nil && fault.KindOf(err) != fault.NotFound {
		return nil, err
	}
	for _, h := range hs.Items {
		if h.Spec.ScaleTargetRef.Kind == kindName[kind] && h.Spec.ScaleTargetRef.Name == w.Metadata.Name {
			n.HPA = h.Metadata.Name
		}
	}
	return n, nil
}

// pods lists the pods of a selector, by name.
func (b *Backend) pods(ctx context.Context, c *client, ns, sel string) ([]pod, error) {
	var list podList
	if err := c.get(ctx, coreAPI+"/namespaces/"+url.PathEscape(ns)+"/pods?labelSelector="+url.QueryEscape(sel), &list); err != nil {
		return nil, err
	}
	sort.Slice(list.Items, func(i, j int) bool { return list.Items[i].Metadata.Name < list.Items[j].Metadata.Name })
	return list.Items, nil
}

// Reasons Describe gives.
const (
	NoObject   = "err.detail.kube.workload_missing"
	NoReplicas = "err.detail.kube.no_replicas_daemonset"
	NoReload   = "err.detail.kube.no_reload"
	NoEnable   = "err.detail.kube.no_enable"
)

// scalable is why a workload's replicas cannot be set (empty Key = they can).
func scalable(n *spi.KubeNative) spi.Text {
	switch {
	case n.Kind == spi.KubeDaemonSet:
		return spi.Key(NoReplicas)
	case n.HPA != "":
		return spi.Key("err.detail.kube.scaled_by_hpa", "hpa", n.HPA)
	}
	return spi.Text{}
}

// Describe: start from zero replicas, stop from any other count (both
// refused for a DaemonSet and a workload an autoscaler scales), restart
// always; no reload, enable or disable.
func (b *Backend) Describe(_ context.Context, _ spi.Ref, o spi.Observation) spi.Capabilities {
	yes := spi.Support{OK: true}
	no := func(key string, kv ...string) spi.Support { return spi.Support{Reason: spi.Key(key, kv...)} }
	c := spi.Capabilities{Ops: map[spi.Action]spi.Support{spi.ActReload: no(NoReload), spi.ActEnable: no(NoEnable), spi.ActDisable: no(NoEnable)},
		Read: map[string]spi.Support{spi.ReadLogs: yes, spi.ReadLogsFollow: yes, spi.ReadStats: yes}, Ext: describeExt(o)}
	n := o.Native.Kube
	if !o.Present || n == nil {
		for _, a := range []spi.Action{spi.ActStart, spi.ActStop, spi.ActRestart} {
			c.Ops[a] = no(NoObject)
		}
		for k := range c.Read {
			c.Read[k] = no(NoObject)
		}
		return c
	}
	c.Ops[spi.ActRestart] = yes
	if why := scalable(n); why.Key != "" {
		c.Ops[spi.ActStart], c.Ops[spi.ActStop] = spi.Support{Reason: why}, spi.Support{Reason: why}
		return c
	}
	c.Ops[spi.ActStart], c.Ops[spi.ActStop] = yes, no("err.detail.kube.no_replicas_running")
	if n.Replicas > 0 {
		c.Ops[spi.ActStart], c.Ops[spi.ActStop] = no("err.detail.kube.already_replicas", "replicas", strconv.Itoa(n.Replicas)), yes
	}
	return c
}

// RestartedAt is the annotation kubectl rollout restart sets on the pod
// template.
const RestartedAt = "kubectl.kubernetes.io/restartedAt"

// Act: start sets the replicas to the reference's (at least 1), stop to
// 0 (the scale subresource); restart stamps the pod template.
func (b *Backend) Act(ctx context.Context, r spi.Ref, a spi.Action) error {
	k, err := workloadOf(r)
	if err != nil {
		return err
	}
	c, err := b.api()
	if err != nil {
		return err
	}
	switch a {
	case spi.ActStart:
		return b.scale(ctx, c, k, max(k.Replicas, 1))
	case spi.ActStop:
		return b.scale(ctx, c, k, 0)
	case spi.ActRestart:
		patch := map[string]any{"spec": map[string]any{"template": map[string]any{"metadata": map[string]any{
			"annotations": map[string]string{RestartedAt: b.Clock.Now().UTC().Format("2006-01-02T15:04:05Z07:00")}}}}}
		return c.patch(ctx, workloadPath(k.Namespace, k.Kind, k.Name), strategicPatch, patch, nil)
	}
	return fault.User(fault.Unsupported, "err.detail.kube.of_a_kubernetes_workload", map[string]string{"name": fmt.Sprint(a)}, "%s of a kubernetes workload", a)
}

// scale sets a workload's replicas (its scale subresource).
func (b *Backend) scale(ctx context.Context, c *client, k spi.KubeRef, n int) error {
	if k.Kind == spi.KubeDaemonSet {
		return fault.User(fault.Unsupported, "err.detail.kube.no_replicas", nil, "%s", NoReplicas)
	}
	return c.patch(ctx, workloadPath(k.Namespace, k.Kind, k.Name)+"/scale", mergePatch, map[string]any{"spec": map[string]int{"replicas": n}}, nil)
}

// Stats sums the usage of the workload's pods (metrics.k8s.io: a rate,
// CPURate, not a counter). No metrics API (metrics-server not
// installed) is not supported.
func (b *Backend) Stats(ctx context.Context, r spi.Ref) (spi.Sample, error) {
	k, err := workloadOf(r)
	if err != nil {
		return spi.Sample{}, err
	}
	c, err := b.api()
	if err != nil {
		return spi.Sample{}, err
	}
	var w workload
	if err := c.get(ctx, workloadPath(k.Namespace, k.Kind, k.Name), &w); err != nil {
		return spi.Sample{}, err
	}
	var list podMetricsList
	if err := c.get(ctx, metricsAPI+"/namespaces/"+url.PathEscape(k.Namespace)+"/pods?labelSelector="+url.QueryEscape(labels(w.Spec.Selector)), &list); err != nil {
		if fault.KindOf(err) == fault.NotFound {
			return spi.Sample{}, fault.User(fault.Unsupported, "err.detail.kube.cluster_serves_metrics_api_metrics_server", nil, "the cluster serves no metrics API (metrics-server is not installed)")
		}
		return spi.Sample{}, err
	}
	out := spi.Sample{CPUNanos: -1, Pids: -1, IORead: -1, IOWrite: -1, NetRx: -1, NetTx: -1, At: b.Clock.Now().Unix()}
	for _, p := range list.Items {
		for _, ct := range p.Containers {
			cpu, _ := Quantity(ct.Usage["cpu"])
			mem, _ := Quantity(ct.Usage["memory"])
			out.CPURate += int64(cpu * 1e9)
			out.MemBytes += int64(mem)
		}
	}
	return out, nil
}

// Quantity reads a Kubernetes quantity (decimal or binary suffix) as a
// number of units.
func Quantity(s string) (float64, bool) {
	for _, x := range []struct {
		suffix string
		mul    float64
	}{{"Ki", 1 << 10}, {"Mi", 1 << 20}, {"Gi", 1 << 30}, {"Ti", 1 << 40}, {"Pi", 1 << 50}, {"Ei", 1 << 60},
		{"n", 1e-9}, {"u", 1e-6}, {"m", 1e-3}, {"k", 1e3}, {"M", 1e6}, {"G", 1e9}, {"T", 1e12}, {"P", 1e15}, {"E", 1e18}} {
		if v, ok := strings.CutSuffix(s, x.suffix); ok {
			f, err := strconv.ParseFloat(v, 64)
			return f * x.mul, err == nil
		}
	}
	f, err := strconv.ParseFloat(s, 64)
	return f, err == nil
}

// Watch follows the three workload kinds cluster-wide from a fresh list
// (its resourceVersion) and reports each change of an allowed workload.
// It ends when any stream ends or reports 410 Gone (the version is too
// old): the caller subscribes again, which lists again, and a full pass
// catches up what changed meanwhile.
func (b *Backend) Watch(ctx context.Context) (<-chan spi.Ref, error) {
	c, err := b.api()
	if err != nil {
		return nil, err
	}
	versions := map[string]string{}
	for _, kind := range Kinds {
		var list workloadList
		if err := c.get(ctx, appsAPI+"/"+kind+"s?limit=1", &list); err != nil {
			return nil, err
		}
		versions[kind] = list.Metadata.ResourceVersion
	}
	sctx, cancel := context.WithCancel(ctx)
	bodies := map[string]io.ReadCloser{}
	for _, kind := range Kinds {
		body, err := c.stream(sctx, appsAPI+"/"+kind+"s?watch=1&resourceVersion="+url.QueryEscape(versions[kind]))
		if err != nil {
			for _, b := range bodies {
				b.Close()
			}
			cancel()
			return nil, err
		}
		bodies[kind] = body
	}
	out := make(chan spi.Ref, 64)
	var wg sync.WaitGroup
	for kind, body := range bodies {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer cancel()
			defer body.Close()
			dec := json.NewDecoder(body)
			for {
				var ev watchEvent
				if dec.Decode(&ev) != nil || ev.Type == "ERROR" {
					return // 410 Gone or another failure: subscribe again
				}
				var w workload
				if json.Unmarshal(ev.Object, &w) != nil || !b.allowed(w.Metadata.Namespace) || ev.Type == "BOOKMARK" {
					continue
				}
				ref := spi.Ref{Kind: spi.RuntimeKube, Kube: &spi.KubeRef{Namespace: w.Metadata.Namespace, Kind: kind, Name: w.Metadata.Name, UID: w.Metadata.UID}}
				select {
				case out <- ref:
				case <-sctx.Done():
					return
				}
			}
		}()
	}
	go func() {
		wg.Wait()
		cancel()
		close(out)
	}()
	return out, nil
}

// hostPaths are the node paths a workload's pod template mounts
// (hostPath volumes), sorted, each once: the workload's anchors.
func hostPaths(w workload) []string {
	var out []string
	for _, v := range w.template().Spec.Volumes {
		if v.HostPath != nil && v.HostPath.Path != "" && !slices.Contains(out, v.HostPath.Path) {
			out = append(out, v.HostPath.Path)
		}
	}
	slices.Sort(out)
	return out
}
