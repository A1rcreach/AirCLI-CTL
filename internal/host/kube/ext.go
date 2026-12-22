package kube

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// The extensions the backend implements (the operation contract declares
// them: internal/api Extensions, runtime kube).
const (
	extScale    = "scale"
	extPods     = "pods"
	extRelated  = "related"
	extHPA      = "hpa"
	extHistory  = "history"
	extRollback = "rollout.undo"
)

// ObjectExtensions are the extensions Describe reports.
var ObjectExtensions = []string{extScale, extPods, extRelated, extHPA, extHistory, extRollback}

// Annotations a Deployment's ReplicaSets carry: the revision they are,
// and the revisions they were before a rollout returned to them.
const (
	RevisionAnnotation = "deployment.kubernetes.io/revision"
	RevisionHistory    = "deployment.kubernetes.io/revision-history"
	templateHash       = "pod-template-hash"
)

// NoRollback is why a StatefulSet or DaemonSet cannot be rolled back.
const NoRollback = "err.detail.kube.no_rollback"

// describeExt is what each extension needs of the workload now.
func describeExt(o spi.Observation) map[string]spi.Support {
	yes := spi.Support{OK: true}
	no := func(key string) spi.Support { return spi.Support{Reason: spi.Key(key)} }
	out := map[string]spi.Support{}
	n := o.Native.Kube
	if !o.Present || n == nil {
		for _, e := range ObjectExtensions {
			out[e] = no(NoObject)
		}
		return out
	}
	for _, e := range []string{extPods, extRelated, extHPA, extHistory} {
		out[e] = yes
	}
	out[extScale] = yes
	if why := scalable(n); why.Key != "" {
		out[extScale] = spi.Support{Reason: why}
	}
	out[extRollback] = yes
	if n.Kind != spi.KubeDeployment {
		out[extRollback] = no(NoRollback)
	}
	return out
}

func decode(params []byte, v any) error {
	if len(params) == 0 {
		params = []byte("{}")
	}
	d := json.NewDecoder(bytes.NewReader(params))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return fault.User(fault.Invalid, "err.detail.docker.extension_params", nil, "extension params: %v", err)
	}
	return nil
}

func unknown(name string) error {
	return fault.User(fault.Unsupported, "err.detail.kube.kubernetes_has_no_extension", map[string]string{"extension": fmt.Sprint(name)}, "kubernetes has no extension %q", name)
}

type scaleParams struct {
	Name     string `json:"name"`
	Replicas int    `json:"replicas"`
}

type rollbackParams struct {
	Name     string `json:"name"`
	Revision int64  `json:"revision"`
}

type nameParams struct {
	Name string `json:"name"`
}

// object is the workload of an extension and the client.
func (b *Backend) object(r *spi.Ref, name string) (spi.KubeRef, *client, error) {
	if r == nil {
		return spi.KubeRef{}, nil, fault.User(fault.Invalid, "err.detail.kube.kubernetes_extension_acts_on_a_workload", map[string]string{"extension": fmt.Sprint(name)}, "kubernetes extension %s acts on a workload", name)
	}
	k, err := workloadOf(*r)
	if err != nil {
		return k, nil, err
	}
	c, err := b.api()
	return k, c, err
}

// current reads the workload of k, refusing another one of the name.
func current(ctx context.Context, c *client, k spi.KubeRef) (workload, error) {
	var w workload
	if err := c.get(ctx, workloadPath(k.Namespace, k.Kind, k.Name), &w); err != nil {
		return w, err
	}
	if k.UID != "" && w.Metadata.UID != k.UID {
		return w, fault.User(fault.Conflict, "err.detail.kube.is_another_object_now_uid", map[string]string{"name": fmt.Sprint(k.Kind), "value": fmt.Sprint(k.Namespace), "other": fmt.Sprint(k.Name), "uid": fmt.Sprint(w.Metadata.UID)}, "%s %s/%s is another object now (uid %s)", k.Kind, k.Namespace, k.Name, w.Metadata.UID)
	}
	return w, nil
}

// ExtRead answers pods, related, hpa and history.
func (b *Backend) ExtRead(ctx context.Context, r *spi.Ref, name string, params []byte) ([]byte, error) {
	if !slices.Contains([]string{extPods, extRelated, extHPA, extHistory}, name) {
		return nil, unknown(name)
	}
	if err := decode(params, &nameParams{}); err != nil {
		return nil, err
	}
	k, c, err := b.object(r, name)
	if err != nil {
		return nil, err
	}
	w, err := current(ctx, c, k)
	if err != nil {
		return nil, err
	}
	switch name {
	case extPods:
		n, err := b.native(ctx, c, k.Kind, w)
		if err != nil {
			return nil, err
		}
		type podOut struct {
			Name      string `json:"name"`
			Phase     string `json:"phase"`
			Node      string `json:"node"`
			IP        string `json:"ip"`
			Ready     bool   `json:"ready"`
			Restarts  int    `json:"restarts"`
			Waiting   string `json:"waiting,omitempty"`
			StartedAt string `json:"started_at"`
		}
		out := struct {
			Pods []podOut `json:"pods"`
		}{Pods: []podOut{}}
		for _, p := range n.Pods {
			out.Pods = append(out.Pods, podOut{p.Name, p.Phase, p.Node, p.IP, p.Ready, p.Restarts, p.Waiting, p.StartedAt})
		}
		return json.Marshal(out)
	case extRelated:
		return b.related(ctx, c, w)
	case extHPA:
		return b.hpa(ctx, c, k, w)
	}
	return b.history(ctx, c, k, w)
}

type related struct {
	Name   string `json:"name"`
	Detail string `json:"detail"`
}

// related lists the Services whose selector matches the pod template's
// labels, the Ingresses routing to them, and the ConfigMaps and Secrets
// the template refers to (names and where; never a Secret's data).
func (b *Backend) related(ctx context.Context, c *client, w workload) ([]byte, error) {
	ns := url.PathEscape(w.Metadata.Namespace)
	t := w.template()
	out := struct {
		Services   []related `json:"services"`
		Ingresses  []related `json:"ingresses"`
		ConfigMaps []related `json:"config_maps"`
		Secrets    []related `json:"secrets"`
	}{Services: []related{}, Ingresses: []related{}, ConfigMaps: []related{}, Secrets: []related{}}
	var svcs kubeServiceList
	if err := c.get(ctx, coreAPI+"/namespaces/"+ns+"/services", &svcs); err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for _, s := range svcs.Items {
		if len(s.Spec.Selector) == 0 {
			continue
		}
		match := true
		for k, v := range s.Spec.Selector {
			match = match && t.Metadata.Labels[k] == v
		}
		if !match {
			continue
		}
		names[s.Metadata.Name] = true
		var ports []string
		for _, p := range s.Spec.Ports {
			x := strconv.Itoa(p.Port) + "/" + p.Protocol
			if p.NodePort > 0 {
				x += " (node " + strconv.Itoa(p.NodePort) + ")"
			}
			ports = append(ports, x)
		}
		out.Services = append(out.Services, related{s.Metadata.Name, s.Spec.Type + " " + strings.Join(ports, ", ")})
	}
	var ings ingressList
	if err := c.get(ctx, networkingAPI+"/namespaces/"+ns+"/ingresses", &ings); err != nil && fault.KindOf(err) != fault.NotFound {
		return nil, err
	}
	for _, in := range ings.Items {
		var routes []string
		for _, rule := range in.Spec.Rules {
			if rule.HTTP == nil {
				continue
			}
			for _, p := range rule.HTTP.Paths {
				if p.Backend.Service != nil && names[p.Backend.Service.Name] {
					routes = append(routes, rule.Host+p.Path+" → "+p.Backend.Service.Name)
				}
			}
		}
		if len(routes) > 0 {
			out.Ingresses = append(out.Ingresses, related{in.Metadata.Name, strings.Join(routes, ", ")})
		}
	}
	cms, secs := map[string][]string{}, map[string][]string{}
	for _, ct := range t.Spec.Containers {
		for _, e := range ct.Env {
			if e.ValueFrom == nil {
				continue
			}
			if r := e.ValueFrom.ConfigMapKeyRef; r != nil {
				cms[r.Name] = append(cms[r.Name], "env "+e.Name+" ("+ct.Name+")")
			}
			if r := e.ValueFrom.SecretKeyRef; r != nil {
				secs[r.Name] = append(secs[r.Name], "env "+e.Name+" ("+ct.Name+")")
			}
		}
		for _, e := range ct.EnvFrom {
			if e.ConfigMapRef != nil {
				cms[e.ConfigMapRef.Name] = append(cms[e.ConfigMapRef.Name], "envFrom ("+ct.Name+")")
			}
			if e.SecretRef != nil {
				secs[e.SecretRef.Name] = append(secs[e.SecretRef.Name], "envFrom ("+ct.Name+")")
			}
		}
	}
	for _, v := range t.Spec.Volumes {
		if v.ConfigMap != nil {
			cms[v.ConfigMap.Name] = append(cms[v.ConfigMap.Name], "volume")
		}
		if v.Secret != nil {
			secs[v.Secret.SecretName] = append(secs[v.Secret.SecretName], "volume")
		}
	}
	for _, x := range []struct {
		from map[string][]string
		to   *[]related
	}{{cms, &out.ConfigMaps}, {secs, &out.Secrets}} {
		ks := make([]string, 0, len(x.from))
		for k := range x.from {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		for _, k := range ks {
			*x.to = append(*x.to, related{k, strings.Join(x.from[k], ", ")})
		}
	}
	return json.Marshal(out)
}

// hpa is the autoscaler that sets the workload's replicas.
func (b *Backend) hpa(ctx context.Context, c *client, k spi.KubeRef, w workload) ([]byte, error) {
	type hpaOut struct {
		Name    string `json:"name"`
		Min     int    `json:"min"`
		Max     int    `json:"max"`
		Current int    `json:"current"`
		Desired int    `json:"desired"`
	}
	var hs hpaList
	if err := c.get(ctx, autoscaleAPI+"/namespaces/"+url.PathEscape(k.Namespace)+"/horizontalpodautoscalers", &hs); err != nil && fault.KindOf(err) != fault.NotFound {
		return nil, err
	}
	out := hpaOut{}
	for _, h := range hs.Items {
		if h.Spec.ScaleTargetRef.Kind == kindName[k.Kind] && h.Spec.ScaleTargetRef.Name == w.Metadata.Name {
			out = hpaOut{Name: h.Metadata.Name, Min: 1, Max: h.Spec.MaxReplicas, Current: h.Status.CurrentReplicas, Desired: h.Status.DesiredReplicas}
			if h.Spec.MinReplicas != nil {
				out.Min = *h.Spec.MinReplicas
			}
		}
	}
	return json.Marshal(out)
}

// revision is one revision of a workload with its pod template.
type revision struct {
	Number   int64
	Was      []int64 // a ReplicaSet's earlier numbers (revision-history)
	Created  string
	Template json.RawMessage
}

// owned reports whether m is owned by workload uid.
func owned(m meta, uid string) bool {
	for _, o := range m.OwnerReferences {
		if o.UID == uid {
			return true
		}
	}
	return false
}

// revisions lists a workload's revisions, newest first: a Deployment's
// ReplicaSets, a StatefulSet's or DaemonSet's ControllerRevisions.
func (b *Backend) revisions(ctx context.Context, c *client, k spi.KubeRef, w workload) ([]revision, error) {
	ns := url.PathEscape(k.Namespace)
	sel := url.QueryEscape(labels(w.Spec.Selector))
	var out []revision
	if k.Kind == spi.KubeDeployment {
		var list replicaSetList
		if err := c.get(ctx, appsAPI+"/namespaces/"+ns+"/replicasets?labelSelector="+sel, &list); err != nil {
			return nil, err
		}
		for _, rs := range list.Items {
			n, err := strconv.ParseInt(rs.Metadata.Annotations[RevisionAnnotation], 10, 64)
			if !owned(rs.Metadata, w.Metadata.UID) || err != nil {
				continue
			}
			r := revision{Number: n, Created: rs.Metadata.CreationTimestamp, Template: rs.Spec.Template}
			for _, x := range strings.Split(rs.Metadata.Annotations[RevisionHistory], ",") {
				if v, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64); err == nil {
					r.Was = append(r.Was, v)
				}
			}
			out = append(out, r)
		}
	} else {
		var list controllerRevisionList
		if err := c.get(ctx, appsAPI+"/namespaces/"+ns+"/controllerrevisions?labelSelector="+sel, &list); err != nil {
			return nil, err
		}
		for _, cr := range list.Items {
			if !owned(cr.Metadata, w.Metadata.UID) {
				continue
			}
			var data struct {
				Spec struct {
					Template json.RawMessage `json:"template"`
				} `json:"spec"`
			}
			_ = json.Unmarshal(cr.Data, &data)
			out = append(out, revision{Number: cr.Revision, Created: cr.Metadata.CreationTimestamp, Template: data.Spec.Template})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Number > out[j].Number })
	return out, nil
}

// history lists the revisions with their images; the newest is the one
// running.
func (b *Backend) history(ctx context.Context, c *client, k spi.KubeRef, w workload) ([]byte, error) {
	revs, err := b.revisions(ctx, c, k, w)
	if err != nil {
		return nil, err
	}
	type revOut struct {
		Revision int64    `json:"revision"`
		Images   []string `json:"images"`
		Created  string   `json:"created"`
		Current  bool     `json:"current"`
	}
	out := struct {
		Revisions []revOut `json:"revisions"`
	}{Revisions: []revOut{}}
	for i, r := range revs {
		var t podTemplate
		_ = json.Unmarshal(r.Template, &t)
		images := []string{}
		for _, ct := range t.Spec.Containers {
			images = append(images, ct.Image)
		}
		out.Revisions = append(out.Revisions, revOut{Revision: r.Number, Images: images, Created: r.Created, Current: i == 0})
	}
	return json.Marshal(out)
}

// target is the pod template of revision n (a ReplicaSet that is or was
// revision n), without the ReplicaSet's own pod-template-hash label.
func (b *Backend) target(ctx context.Context, c *client, k spi.KubeRef, w workload, n int64) (map[string]any, bool, error) {
	revs, err := b.revisions(ctx, c, k, w)
	if err != nil {
		return nil, false, err
	}
	for i, r := range revs {
		if r.Number != n && !slices.Contains(r.Was, n) {
			continue
		}
		var t map[string]any
		if err := json.Unmarshal(r.Template, &t); err != nil {
			return nil, false, fault.User(fault.ServiceFailed, "err.detail.kube.kubernetes_api_unreadable_template_revision", map[string]string{"revision": fmt.Sprint(n)}, "kubernetes API: unreadable template of revision %d", n)
		}
		if md, ok := t["metadata"].(map[string]any); ok {
			if ls, ok := md["labels"].(map[string]any); ok {
				delete(ls, templateHash)
			}
		}
		return t, i == 0, nil
	}
	return nil, false, fault.User(fault.NotFound, "err.detail.kube.has_no_revision", map[string]string{"name": fmt.Sprint(k.Kind), "value": fmt.Sprint(k.Namespace), "other": fmt.Sprint(k.Name), "revision": fmt.Sprint(n)}, "%s %s/%s has no revision %d", k.Kind, k.Namespace, k.Name, n)
}

// ExtUndoOf: a scale's undo is the replicas before it; a rollback has
// none (final).
func (b *Backend) ExtUndoOf(ctx context.Context, r *spi.Ref, name string, params []byte) ([]byte, error) {
	if name != extScale {
		return nil, nil
	}
	k, c, err := b.object(r, name)
	if err != nil {
		return nil, err
	}
	w, err := current(ctx, c, k)
	if err != nil {
		return nil, err
	}
	return json.Marshal(scaleParams{Replicas: replicas(k.Kind, w)})
}

// ExtAct scales a Deployment or StatefulSet, or returns a Deployment to
// a revision's pod template (a JSON patch replacing the template, tested
// against the workload's UID: kubectl rollout undo --to-revision).
func (b *Backend) ExtAct(ctx context.Context, r *spi.Ref, name string, params []byte) (*spi.Ref, error) {
	k, c, err := b.object(r, name)
	if err != nil {
		return nil, err
	}
	switch name {
	case extScale:
		var p scaleParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		if p.Replicas < 0 || p.Replicas > MaxReplicas {
			return nil, fault.User(fault.Invalid, "err.detail.kube.replicas_must_be_0_to", map[string]string{"value": fmt.Sprint(MaxReplicas)}, "replicas must be 0 to %d", MaxReplicas)
		}
		if _, err := current(ctx, c, k); err != nil {
			return nil, err
		}
		return nil, b.scale(ctx, c, k, p.Replicas)
	case extRollback:
		var p rollbackParams
		if err := decode(params, &p); err != nil {
			return nil, err
		}
		if k.Kind != spi.KubeDeployment {
			return nil, fault.User(fault.Unsupported, "err.detail.kube.no_rollback", nil, "%s", NoRollback)
		}
		if p.Revision <= 0 {
			return nil, fault.User(fault.Invalid, "err.detail.kube.name_revision_return_history_lists_them", nil, "name the revision to return to (history lists them)")
		}
		w, err := current(ctx, c, k)
		if err != nil {
			return nil, err
		}
		t, now, err := b.target(ctx, c, k, w, p.Revision)
		if err != nil {
			return nil, err
		}
		if now {
			return nil, fault.User(fault.Conflict, "err.detail.kube.revision_is_the_one_running", map[string]string{"revision": fmt.Sprint(p.Revision)}, "revision %d is the one running", p.Revision)
		}
		patch := []map[string]any{{"op": "test", "path": "/metadata/uid", "value": w.Metadata.UID}, {"op": "replace", "path": "/spec/template", "value": t}}
		return nil, c.patch(ctx, workloadPath(k.Namespace, k.Kind, k.Name), jsonPatch, patch, nil)
	}
	return nil, unknown(name)
}

// MaxReplicas bounds a scale.
const MaxReplicas = 1000

// ExtUndo sets a scaled workload's replicas back.
func (b *Backend) ExtUndo(ctx context.Context, r *spi.Ref, name string, undo []byte) error {
	if name != extScale {
		return unknown(name)
	}
	var u scaleParams
	if err := jsonstrict.Decode(undo, &u); err != nil {
		return err
	}
	k, c, err := b.object(r, name)
	if err != nil {
		return err
	}
	if _, err := current(ctx, c, k); err != nil {
		if fault.KindOf(err) == fault.NotFound {
			return nil
		}
		return err
	}
	return b.scale(ctx, c, k, u.Replicas)
}

// ExtDone tells whether a rollback took effect: the workload runs the
// pod template of the revision it returned to.
func (b *Backend) ExtDone(ctx context.Context, r *spi.Ref, name string, params []byte) (bool, error) {
	if name != extRollback {
		return false, nil
	}
	var p rollbackParams
	if err := decode(params, &p); err != nil {
		return false, err
	}
	k, c, err := b.object(r, name)
	if err != nil {
		return false, err
	}
	w, err := current(ctx, c, k)
	if err != nil {
		return false, err
	}
	t, _, err := b.target(ctx, c, k, w, p.Revision)
	if err != nil {
		return false, err
	}
	var now map[string]any
	if err := json.Unmarshal(w.Spec.Template, &now); err != nil {
		return false, err
	}
	return reflect.DeepEqual(now, t), nil
}

// ExtLong: Kubernetes has no long task.
func (b *Backend) ExtLong(_ context.Context, name string, _, _ []byte, _ func(string)) error {
	return unknown(name)
}
