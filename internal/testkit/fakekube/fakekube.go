// Package fakekube is a Kubernetes API server stand-in for tests: the
// subset of the REST API airctl uses (version; Deployments, StatefulSets
// and DaemonSets with list, get, watch, patch — merge, strategic merge as
// a merge, JSON patch test/replace — and the scale subresource;
// ReplicaSets and ControllerRevisions as revisions; pods with logs;
// HorizontalPodAutoscalers; Services; Ingresses; pod metrics) over TLS on
// a loopback port, with a client certificate it issues and a kubeconfig
// it writes. A watch whose version expired (410 Gone), a pod in
// CrashLoopBackOff and a cluster without metrics are injectable. No pod
// ever runs: pods are made up from a workload's replicas.
package fakekube

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Workload is a Deployment, StatefulSet or DaemonSet.
type Workload struct {
	Kind        string // deployment|statefulset|daemonset
	Namespace   string
	Name        string
	UID         string
	Replicas    int // ignored for a daemon set (one node: one pod)
	Labels      map[string]string
	Annotations map[string]string
	// Template is the pod template (JSON; "" = one container "app" of
	// Image with the pod labels app=<name>).
	Template json.RawMessage
	Image    string
	// CrashLoop: its pods' containers wait in CrashLoopBackOff.
	CrashLoop bool
	Logs      []LogEntry
	// CPU and Memory are each pod's usage (metrics): "12m", "64Mi".
	CPU, Memory string
}

// LogEntry is one line every pod of a workload wrote.
type LogEntry struct {
	At   time.Time
	Text string
}

// HPA is a HorizontalPodAutoscaler targeting a workload.
type HPA struct {
	Namespace, Name, Kind, Target string // Kind as the API spells it (Deployment)
	Min, Max                      int
}

// Service is a Service selecting pods.
type Service struct {
	Namespace, Name, Type string
	Selector              map[string]string
	Port                  int
}

// Ingress routes Host/Path to a Service.
type Ingress struct {
	Namespace, Name, Host, Path, Service string
}

// State is the cluster.
type State struct {
	Workloads []Workload
	HPAs      []HPA
	Services  []Service
	Ingresses []Ingress
	// NoMetrics: the cluster serves no metrics API.
	NoMetrics bool
	// GoneOnce: the first watch answers 410 Gone (its version expired).
	GoneOnce bool
}

// Server is a running fake API server.
type Server struct {
	URL string
	// Kubeconfig is the kubeconfig Serve wrote (client certificate).
	Kubeconfig string

	mu      sync.Mutex
	st      State
	rv      int64
	rs      map[string][]*replicaSet // workload uid → its ReplicaSets
	crs     map[string][]*revision   // workload uid → its ControllerRevisions
	gen     map[string]int64
	watches []chan watchEvent
	gone    bool
	ln      net.Listener
	srv     *http.Server
	// Calls counts requests by method and path (without the query).
	Calls map[string]int
}

type replicaSet struct {
	Name     string
	Revision int64
	History  []int64
	Created  time.Time
	Template json.RawMessage
}

type revision struct {
	Name     string
	Revision int64
	Template json.RawMessage
}

type watchEvent struct {
	Kind string
	Body []byte
}

// UID is a deterministic UID for a name.
func UID(name string) string {
	h := sha256.Sum256([]byte(name))
	x := hex.EncodeToString(h[:16])
	return x[0:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:32]
}

// Serve starts the server on 127.0.0.1 (a free port) and writes a
// kubeconfig for it at kubeconfig (mode 0600; client certificate).
func Serve(kubeconfig string, st State) (*Server, error) {
	return ServeAt("127.0.0.1:0", kubeconfig, st)
}

// ServeAt is Serve on addr.
func ServeAt(addr, kubeconfig string, st State) (*Server, error) {
	ca, caKey, err := newCA()
	if err != nil {
		return nil, err
	}
	serverCert, err := issue(ca, caKey, false)
	if err != nil {
		return nil, err
	}
	clientCert, err := issue(ca, caKey, true)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	ln, err := tls.Listen("tcp", addr, &tls.Config{Certificates: []tls.Certificate{serverCert.pair}, ClientCAs: pool,
		ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12})
	if err != nil {
		return nil, err
	}
	s := &Server{URL: "https://" + ln.Addr().String(), Kubeconfig: kubeconfig, ln: ln, rs: map[string][]*replicaSet{},
		crs: map[string][]*revision{}, gen: map[string]int64{}, Calls: map[string]int{}, gone: st.GoneOnce}
	s.Set(st)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})
	b64 := base64.StdEncoding.EncodeToString
	cfg := "kind: Config\nclusters:\n- cluster:\n    certificate-authority-data: " + b64(caPEM) +
		"\n    server: " + s.URL + "\n  name: fake\ncontexts:\n- context:\n    cluster: fake\n    user: admin\n  name: fake\n" +
		"current-context: fake\npreferences: {}\nusers:\n- name: admin\n  user:\n    client-certificate-data: " + b64(clientCert.certPEM) +
		"\n    client-key-data: " + b64(clientCert.keyPEM) + "\n"
	if kubeconfig != "" {
		if err := os.WriteFile(kubeconfig, []byte(cfg), 0o600); err != nil {
			ln.Close()
			return nil, err
		}
		if err := os.Chmod(kubeconfig, 0o600); err != nil {
			ln.Close()
			return nil, err
		}
	}
	s.srv = &http.Server{Handler: http.HandlerFunc(s.serve), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = s.srv.Serve(ln) }()
	return s, nil
}

// Close stops the server.
func (s *Server) Close() {
	_ = s.srv.Close()
	s.mu.Lock()
	for _, w := range s.watches {
		close(w)
	}
	s.watches = nil
	s.mu.Unlock()
}

// Set replaces the cluster (each Deployment gets revision 1, each other
// workload its first ControllerRevision, unless it has them already).
func (s *Server) Set(st State) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range st.Workloads {
		w := &st.Workloads[i]
		if w.UID == "" {
			w.UID = UID(w.Kind + "/" + w.Namespace + "/" + w.Name)
		}
		if len(w.Template) == 0 || string(w.Template) == "null" { // none (a state file holds null)
			t := map[string]any{"metadata": map[string]any{"labels": map[string]string{"app": w.Name}},
				"spec": map[string]any{"containers": []any{map[string]any{"name": "app", "image": w.Image}}}}
			w.Template, _ = json.Marshal(t)
		}
		if _, ok := s.gen[w.UID]; !ok {
			s.gen[w.UID] = 1
			s.revise(w)
		}
	}
	s.st = st
	s.rv++
}

// State is a copy of the cluster.
func (s *Server) State() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, _ := json.Marshal(s.st)
	var out State
	_ = json.Unmarshal(b, &out)
	return out
}

// Update changes the workload kind/ns/name under the lock and notifies
// watches.
func (s *Server) Update(kind, ns, name string, f func(w *Workload)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if w := s.find(kind, ns, name); w != nil {
		f(w)
		s.changed(w)
	}
}

// ExpireWatches ends every open watch with 410 Gone without holding s.mu
// across channel sends, preventing lock-order deadlocks on full buffers.
func (s *Server) ExpireWatches() {
	s.mu.Lock()
	ws := s.watches
	s.watches = nil
	s.mu.Unlock()
	for _, w := range ws {
		select {
		case w <- watchEvent{Kind: "GONE"}:
		default:
		}
		close(w)
	}
}

// Watches is the number of open watches.
func (s *Server) Watches() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.watches)
}

func (s *Server) find(kind, ns, name string) *Workload {
	for i := range s.st.Workloads {
		w := &s.st.Workloads[i]
		if w.Kind == kind && w.Namespace == ns && w.Name == name {
			return w
		}
	}
	return nil
}

// stripped is a template without its pod-template-hash label.
func stripped(t json.RawMessage) any {
	var m map[string]any
	_ = json.Unmarshal(t, &m)
	if md, ok := m["metadata"].(map[string]any); ok {
		if ls, ok := md["labels"].(map[string]any); ok {
			delete(ls, "pod-template-hash")
		}
	}
	return m
}

// revise records the workload's template as its newest revision: an
// existing ReplicaSet with the template takes the next number (its old
// one goes to its history), else a new one is made.
func (s *Server) revise(w *Workload) {
	if w.Kind != "deployment" {
		list := s.crs[w.UID]
		var top int64
		for _, r := range list {
			top = max(top, r.Revision)
		}
		for _, r := range list {
			if reflect.DeepEqual(stripped(r.Template), stripped(w.Template)) {
				r.Revision = top + 1
				return
			}
		}
		s.crs[w.UID] = append(list, &revision{Name: w.Name + "-" + hash(w.Template), Revision: top + 1, Template: w.Template})
		return
	}
	list := s.rs[w.UID]
	var top int64
	for _, r := range list {
		top = max(top, r.Revision)
	}
	for _, r := range list {
		if reflect.DeepEqual(stripped(r.Template), stripped(w.Template)) {
			if r.Revision != top {
				r.History = append(r.History, r.Revision)
				r.Revision = top + 1
			}
			return
		}
	}
	h := hash(w.Template)
	var t map[string]any
	_ = json.Unmarshal(w.Template, &t)
	md, _ := t["metadata"].(map[string]any)
	if md == nil {
		md = map[string]any{}
		t["metadata"] = md
	}
	ls, _ := md["labels"].(map[string]any)
	if ls == nil {
		ls = map[string]any{}
		md["labels"] = ls
	}
	ls["pod-template-hash"] = h
	raw, _ := json.Marshal(t)
	s.rs[w.UID] = append(list, &replicaSet{Name: w.Name + "-" + h, Revision: top + 1, Created: time.Now(), Template: raw})
}

func hash(t json.RawMessage) string {
	b, _ := json.Marshal(stripped(t))
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])[:10]
}

// changed bumps the version and tells the watches of w's kind.
func (s *Server) changed(w *Workload) {
	s.rv++
	body, _ := json.Marshal(map[string]any{"type": "MODIFIED", "object": s.object(w)})
	for _, c := range s.watches {
		select {
		case c <- watchEvent{Kind: w.Kind, Body: body}:
		default:
		}
	}
}

// replicas is what a workload's spec asks for.
func replicas(w *Workload) int {
	if w.Kind == "daemonset" {
		return 1
	}
	return w.Replicas
}

func (s *Server) template(w *Workload) map[string]any {
	var t map[string]any
	_ = json.Unmarshal(w.Template, &t)
	return t
}

func podLabels(t map[string]any) map[string]string {
	out := map[string]string{}
	if md, ok := t["metadata"].(map[string]any); ok {
		if ls, ok := md["labels"].(map[string]any); ok {
			for k, v := range ls {
				out[k], _ = v.(string)
			}
		}
	}
	return out
}

func containers(t map[string]any) []string {
	var out []string
	if sp, ok := t["spec"].(map[string]any); ok {
		if cs, ok := sp["containers"].([]any); ok {
			for _, c := range cs {
				if m, ok := c.(map[string]any); ok {
					n, _ := m["name"].(string)
					out = append(out, n)
				}
			}
		}
	}
	return out
}

// object is a workload as the API answers it.
func (s *Server) object(w *Workload) map[string]any {
	n := replicas(w)
	ready := n
	if w.CrashLoop {
		ready = 0
	}
	t := s.template(w)
	md := map[string]any{"name": w.Name, "namespace": w.Namespace, "uid": w.UID, "resourceVersion": strconv.FormatInt(s.rv, 10),
		"generation": s.gen[w.UID], "labels": w.Labels, "annotations": w.Annotations, "creationTimestamp": "2026-01-01T00:00:00Z"}
	spec := map[string]any{"selector": map[string]any{"matchLabels": podLabels(t)}, "template": t}
	status := map[string]any{"observedGeneration": s.gen[w.UID]}
	if w.Kind == "daemonset" {
		status["desiredNumberScheduled"], status["numberReady"], status["updatedNumberScheduled"], status["numberAvailable"] = n, ready, n, ready
	} else {
		spec["replicas"] = n
		status["replicas"], status["readyReplicas"], status["updatedReplicas"], status["availableReplicas"] = n, ready, n, ready
	}
	return map[string]any{"metadata": md, "spec": spec, "status": status}
}

// PodUID returns the deterministic UID assigned to the i-th made-up pod of a workload.
func PodUID(namespace, name string, i int) string {
	sum := sha256.Sum256([]byte("pod:" + namespace + "/" + name + "/" + strconv.Itoa(i)))
	h := hex.EncodeToString(sum[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// PodContainerID returns the deterministic 64-hex container ID assigned to a
// container in the i-th made-up pod of a workload.
func PodContainerID(namespace, name string, i int, container string) string {
	sum := sha256.Sum256([]byte("ctr:" + namespace + "/" + name + "/" + strconv.Itoa(i) + "/" + container))
	return hex.EncodeToString(sum[:])
}

// pods are the made-up pods of a workload.
func (s *Server) pods(w *Workload) []map[string]any {
	t := s.template(w)
	var out []map[string]any
	for i := range replicas(w) {
		name := w.Name + "-" + hash(w.Template)[:5] + "-" + strconv.Itoa(i)
		var cs, specCs []any
		for _, c := range containers(t) {
			cid := "containerd://" + PodContainerID(w.Namespace, w.Name, i, c)
			st := map[string]any{"name": c, "containerID": cid, "ready": !w.CrashLoop, "restartCount": 0, "state": map[string]any{"running": map[string]any{}}}
			if w.CrashLoop {
				st["restartCount"] = 5
				st["state"] = map[string]any{"waiting": map[string]any{"reason": "CrashLoopBackOff"}}
			}
			cs = append(cs, st)
			specCs = append(specCs, map[string]any{"name": c})
		}
		phase := "Running"
		out = append(out, map[string]any{
			"metadata": map[string]any{"name": name, "namespace": w.Namespace, "uid": PodUID(w.Namespace, w.Name, i), "labels": podLabels(t),
				"ownerReferences": []any{map[string]any{"kind": "ReplicaSet", "name": w.Name, "uid": w.UID}}},
			"spec":   map[string]any{"nodeName": "node1", "containers": specCs},
			"status": map[string]any{"phase": phase, "podIP": "10.42.0." + strconv.Itoa(10+i), "startTime": "2026-01-01T00:00:00Z", "containerStatuses": cs}})
	}
	return out
}

// matches reports whether labels ls satisfy selector sel (k=v terms).
func matches(sel string, ls map[string]string) bool {
	if sel == "" {
		return true
	}
	for _, term := range strings.Split(sel, ",") {
		k, v, ok := strings.Cut(term, "=")
		if !ok || ls[k] != v {
			return false
		}
	}
	return true
}

var plurals = map[string]string{"deployments": "deployment", "statefulsets": "statefulset", "daemonsets": "daemonset"}

func write(rw http.ResponseWriter, code int, v any) {
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(code)
	_ = json.NewEncoder(rw).Encode(v)
}

func fail(rw http.ResponseWriter, code int, reason, msg string) {
	write(rw, code, map[string]any{"kind": "Status", "status": "Failure", "message": msg, "reason": reason, "code": code})
}

func (s *Server) serve(rw http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.Calls[r.Method+" "+r.URL.Path]++
	s.mu.Unlock()
	p := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	q := r.URL.Query()
	switch {
	case r.URL.Path == "/version":
		write(rw, 200, map[string]string{"gitVersion": "v1.31.0+fake", "major": "1", "minor": "31"})
	case len(p) == 4 && p[0] == "apis" && p[1] == "apps" && plurals[p[3]] != "":
		if q.Get("watch") != "" {
			s.watch(rw, r, plurals[p[3]])
			return
		}
		s.mu.Lock()
		items := []any{}
		for i := range s.st.Workloads {
			if w := &s.st.Workloads[i]; w.Kind == plurals[p[3]] {
				items = append(items, s.object(w))
			}
		}
		rv := strconv.FormatInt(s.rv, 10)
		s.mu.Unlock()
		write(rw, 200, map[string]any{"metadata": map[string]any{"resourceVersion": rv}, "items": items})
	case len(p) >= 7 && p[0] == "apis" && p[1] == "apps" && p[3] == "namespaces" && plurals[p[5]] != "":
		s.workload(rw, r, plurals[p[5]], p[4], p[6], p[7:])
	case len(p) == 6 && p[0] == "apis" && p[1] == "apps" && p[5] == "replicasets":
		s.revisions(rw, p[4], q.Get("labelSelector"), true)
	case len(p) == 6 && p[0] == "apis" && p[1] == "apps" && p[5] == "controllerrevisions":
		s.revisions(rw, p[4], q.Get("labelSelector"), false)
	case len(p) == 5 && p[0] == "api" && p[4] == "pods":
		s.mu.Lock()
		items := []any{}
		for i := range s.st.Workloads {
			w := &s.st.Workloads[i]
			if w.Namespace != p[3] || !matches(q.Get("labelSelector"), podLabels(s.template(w))) {
				continue
			}
			for _, x := range s.pods(w) {
				items = append(items, x)
			}
		}
		s.mu.Unlock()
		write(rw, 200, map[string]any{"items": items})
	case len(p) == 7 && p[0] == "api" && p[4] == "pods" && p[6] == "log":
		s.log(rw, r, p[3], p[5])
	case len(p) == 6 && p[0] == "apis" && p[1] == "autoscaling" && p[5] == "horizontalpodautoscalers":
		s.mu.Lock()
		items := []any{}
		for _, h := range s.st.HPAs {
			if h.Namespace == p[4] {
				items = append(items, map[string]any{"metadata": map[string]any{"name": h.Name, "namespace": h.Namespace},
					"spec":   map[string]any{"scaleTargetRef": map[string]any{"kind": h.Kind, "name": h.Target}, "minReplicas": h.Min, "maxReplicas": h.Max},
					"status": map[string]any{"currentReplicas": h.Min, "desiredReplicas": h.Min}})
			}
		}
		s.mu.Unlock()
		write(rw, 200, map[string]any{"items": items})
	case len(p) == 5 && p[0] == "api" && p[4] == "services":
		s.mu.Lock()
		items := []any{}
		for _, x := range s.st.Services {
			if x.Namespace == p[3] {
				items = append(items, map[string]any{"metadata": map[string]any{"name": x.Name, "namespace": x.Namespace},
					"spec": map[string]any{"type": x.Type, "selector": x.Selector, "ports": []any{map[string]any{"port": x.Port, "protocol": "TCP"}}}})
			}
		}
		s.mu.Unlock()
		write(rw, 200, map[string]any{"items": items})
	case len(p) == 6 && p[0] == "apis" && p[1] == "networking.k8s.io" && p[5] == "ingresses":
		s.mu.Lock()
		items := []any{}
		for _, x := range s.st.Ingresses {
			if x.Namespace == p[4] {
				items = append(items, map[string]any{"metadata": map[string]any{"name": x.Name, "namespace": x.Namespace},
					"spec": map[string]any{"rules": []any{map[string]any{"host": x.Host, "http": map[string]any{"paths": []any{
						map[string]any{"path": x.Path, "backend": map[string]any{"service": map[string]any{"name": x.Service}}}}}}}}})
			}
		}
		s.mu.Unlock()
		write(rw, 200, map[string]any{"items": items})
	case len(p) == 6 && p[0] == "apis" && p[1] == "metrics.k8s.io" && p[5] == "pods":
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.st.NoMetrics {
			fail(rw, 404, "NotFound", "the server could not find the requested resource")
			return
		}
		items := []any{}
		for i := range s.st.Workloads {
			w := &s.st.Workloads[i]
			if w.Namespace != p[4] || !matches(q.Get("labelSelector"), podLabels(s.template(w))) {
				continue
			}
			for range replicas(w) {
				items = append(items, map[string]any{"containers": []any{map[string]any{"usage": map[string]string{"cpu": w.CPU, "memory": w.Memory}}}})
			}
		}
		write(rw, 200, map[string]any{"items": items})
	default:
		fail(rw, 404, "NotFound", "the server could not find the requested resource "+r.URL.Path)
	}
}

func (s *Server) workload(rw http.ResponseWriter, r *http.Request, kind, ns, name string, sub []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w := s.find(kind, ns, name)
	if w == nil {
		fail(rw, 404, "NotFound", kind+"s \""+name+"\" not found")
		return
	}
	switch {
	case r.Method == http.MethodGet && len(sub) == 0:
		write(rw, 200, s.object(w))
	case r.Method == http.MethodPatch && len(sub) == 1 && sub[0] == "scale":
		if kind == "daemonset" {
			fail(rw, 404, "NotFound", "daemonsets has no scale subresource")
			return
		}
		var body struct {
			Spec struct {
				Replicas *int `json:"replicas"`
			} `json:"spec"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil || body.Spec.Replicas == nil || *body.Spec.Replicas < 0 {
			fail(rw, 400, "BadRequest", "invalid scale patch")
			return
		}
		w.Replicas = *body.Spec.Replicas
		s.changed(w)
		write(rw, 200, map[string]any{"spec": map[string]int{"replicas": w.Replicas}})
	case r.Method == http.MethodPatch && len(sub) == 0:
		ct := r.Header.Get("Content-Type")
		var raw json.RawMessage
		if json.NewDecoder(r.Body).Decode(&raw) != nil {
			fail(rw, 400, "BadRequest", "unreadable patch")
			return
		}
		obj := s.object(w)
		switch ct {
		case "application/merge-patch+json", "application/strategic-merge-patch+json":
			var patch map[string]any
			if json.Unmarshal(raw, &patch) != nil {
				fail(rw, 400, "BadRequest", "unreadable patch")
				return
			}
			merge(obj, patch)
		case "application/json-patch+json":
			var ops []struct {
				Op    string          `json:"op"`
				Path  string          `json:"path"`
				Value json.RawMessage `json:"value"`
			}
			if json.Unmarshal(raw, &ops) != nil {
				fail(rw, 400, "BadRequest", "unreadable patch")
				return
			}
			for _, o := range ops {
				switch {
				case o.Op == "test" && o.Path == "/metadata/uid":
					var v string
					_ = json.Unmarshal(o.Value, &v)
					if v != w.UID {
						fail(rw, 422, "Invalid", "the test operation failed")
						return
					}
				case o.Op == "replace" && o.Path == "/spec/template":
					var t map[string]any
					_ = json.Unmarshal(o.Value, &t)
					obj["spec"].(map[string]any)["template"] = t
				default:
					fail(rw, 422, "Invalid", "the fake applies test /metadata/uid and replace /spec/template only")
					return
				}
			}
		default:
			fail(rw, 415, "UnsupportedMediaType", "unsupported patch type "+ct)
			return
		}
		md := obj["metadata"].(map[string]any)
		w.Labels, w.Annotations = strmap(md["labels"]), strmap(md["annotations"])
		spec := obj["spec"].(map[string]any)
		if n, ok := spec["replicas"].(float64); ok {
			w.Replicas = int(n)
		}
		t, _ := json.Marshal(spec["template"])
		if !reflect.DeepEqual(stripped(t), stripped(w.Template)) {
			w.Template = t
			s.gen[w.UID]++
			s.revise(w)
		}
		s.changed(w)
		write(rw, 200, s.object(w))
	default:
		fail(rw, 405, "MethodNotAllowed", "not supported by the fake")
	}
}

func strmap(v any) map[string]string {
	m, ok := v.(map[string]any)
	if !ok {
		if sm, ok := v.(map[string]string); ok {
			return sm
		}
		return nil
	}
	out := map[string]string{}
	for k, x := range m {
		if s, ok := x.(string); ok {
			out[k] = s
		}
	}
	return out
}

// merge applies a JSON merge patch to obj (the workload's maps are
// map[string]any once round-tripped).
func merge(obj map[string]any, patch map[string]any) {
	b, _ := json.Marshal(obj)
	var cur map[string]any
	_ = json.Unmarshal(b, &cur)
	mergeInto(cur, patch)
	for k := range obj {
		delete(obj, k)
	}
	for k, v := range cur {
		obj[k] = v
	}
}

func mergeInto(dst, patch map[string]any) {
	for k, v := range patch {
		if v == nil {
			delete(dst, k)
			continue
		}
		if pm, ok := v.(map[string]any); ok {
			dm, ok := dst[k].(map[string]any)
			if !ok {
				dm = map[string]any{}
			}
			mergeInto(dm, pm)
			dst[k] = dm
			continue
		}
		dst[k] = v
	}
}

func (s *Server) revisions(rw http.ResponseWriter, ns, sel string, rs bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	items := []any{}
	for i := range s.st.Workloads {
		w := &s.st.Workloads[i]
		if w.Namespace != ns || !matches(sel, podLabels(s.template(w))) {
			continue
		}
		own := []any{map[string]any{"kind": strings.ToUpper(w.Kind[:1]) + w.Kind[1:], "name": w.Name, "uid": w.UID}}
		if rs {
			for _, r := range s.rs[w.UID] {
				ann := map[string]string{"deployment.kubernetes.io/revision": strconv.FormatInt(r.Revision, 10)}
				if len(r.History) > 0 {
					var hs []string
					for _, h := range r.History {
						hs = append(hs, strconv.FormatInt(h, 10))
					}
					ann["deployment.kubernetes.io/revision-history"] = strings.Join(hs, ",")
				}
				var t map[string]any
				_ = json.Unmarshal(r.Template, &t)
				items = append(items, map[string]any{"metadata": map[string]any{"name": r.Name, "namespace": ns, "annotations": ann,
					"ownerReferences": own, "creationTimestamp": r.Created.UTC().Format(time.RFC3339)}, "spec": map[string]any{"template": t}})
			}
			continue
		}
		for _, r := range s.crs[w.UID] {
			var t map[string]any
			_ = json.Unmarshal(r.Template, &t)
			t["$patch"] = "replace"
			items = append(items, map[string]any{"metadata": map[string]any{"name": r.Name, "namespace": ns, "ownerReferences": own,
				"creationTimestamp": "2026-01-01T00:00:00Z"}, "revision": r.Revision, "data": map[string]any{"spec": map[string]any{"template": t}}})
		}
	}
	write(rw, 200, map[string]any{"items": items})
}

func (s *Server) log(rw http.ResponseWriter, r *http.Request, ns, podName string) {
	s.mu.Lock()
	var lines []LogEntry
	found := false
	for i := range s.st.Workloads {
		w := &s.st.Workloads[i]
		if w.Namespace != ns {
			continue
		}
		for _, p := range s.pods(w) {
			if p["metadata"].(map[string]any)["name"] == podName {
				found, lines = true, w.Logs
			}
		}
	}
	s.mu.Unlock()
	if !found {
		fail(rw, 404, "NotFound", "pods "+strconv.Quote(podName)+" not found")
		return
	}
	q := r.URL.Query()
	if q.Get("timestamps") != "true" {
		fail(rw, 400, "BadRequest", "the fake answers with timestamps only")
		return
	}
	if since := q.Get("sinceTime"); since != "" {
		t, err := time.Parse(time.RFC3339, since)
		if err != nil {
			fail(rw, 400, "BadRequest", "invalid sinceTime")
			return
		}
		var keep []LogEntry
		for _, l := range lines {
			if !l.At.Before(t) {
				keep = append(keep, l)
			}
		}
		lines = keep
	} else if n, err := strconv.Atoi(q.Get("tailLines")); err == nil && n < len(lines) {
		lines = lines[len(lines)-n:]
	}
	limitBytes := 0
	if lb := q.Get("limitBytes"); lb != "" {
		n, err := strconv.Atoi(lb)
		if err != nil || n < 0 {
			fail(rw, 400, "BadRequest", "invalid limitBytes")
			return
		}
		limitBytes = n
	}
	sort.SliceStable(lines, func(i, j int) bool { return lines[i].At.Before(lines[j].At) })
	rw.Header().Set("Content-Type", "text/plain")
	var written int
	for _, l := range lines {
		line := fmt.Sprintf("%s %s\n", l.At.UTC().Format(time.RFC3339Nano), l.Text)
		if limitBytes > 0 {
			rem := limitBytes - written
			if rem <= 0 {
				break
			}
			if len(line) > rem {
				_, _ = io.WriteString(rw, line[:rem])
				break
			}
		}
		n, _ := io.WriteString(rw, line)
		written += n
	}
}

// watch streams the changes of kind's workloads; an expired version (a
// GoneOnce cluster's first watch, ExpireWatches) ends it with an ERROR
// event of code 410.
func (s *Server) watch(rw http.ResponseWriter, r *http.Request, kind string) {
	fl, _ := rw.(http.Flusher)
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(200)
	goneEv, _ := json.Marshal(map[string]any{"type": "ERROR", "object": map[string]any{"kind": "Status", "code": 410, "reason": "Expired", "message": "too old resource version"}})
	s.mu.Lock()
	if s.gone {
		s.gone = false
		s.mu.Unlock()
		_, _ = rw.Write(append(goneEv, '\n'))
		return
	}
	c := make(chan watchEvent, 64)
	s.watches = append(s.watches, c)
	s.mu.Unlock()
	if fl != nil {
		fl.Flush()
	}
	defer func() {
		s.mu.Lock()
		for i, x := range s.watches {
			if x == c {
				s.watches = append(s.watches[:i], s.watches[i+1:]...)
				break
			}
		}
		s.mu.Unlock()
	}()
	for {
		select {
		case <-r.Context().Done():
			return
		case ev, ok := <-c:
			if !ok {
				return
			}
			if ev.Kind == "GONE" {
				_, _ = rw.Write(append(goneEv, '\n'))
				return
			}
			if ev.Kind != kind {
				continue
			}
			_, _ = rw.Write(append(ev.Body, '\n'))
			if fl != nil {
				fl.Flush()
			}
		}
	}
}

type issued struct {
	pair            tls.Certificate
	certPEM, keyPEM []byte
}

func newCA() (*x509.Certificate, *ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fakekube-ca"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	ca, err := x509.ParseCertificate(der)
	return ca, key, err
}

func issue(ca *x509.Certificate, caKey *ecdsa.PrivateKey, client bool) (issued, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return issued{}, err
	}
	n, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{SerialNumber: n, Subject: pkix.Name{CommonName: "fakekube"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"localhost"}}
	if client {
		tmpl.Subject = pkix.Name{CommonName: "admin", Organization: []string{"system:masters"}}
		tmpl.ExtKeyUsage, tmpl.IPAddresses, tmpl.DNSNames = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, nil, nil
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return issued{}, err
	}
	kd, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return issued{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	return issued{pair: pair, certPEM: certPEM, keyPEM: keyPEM}, err
}
