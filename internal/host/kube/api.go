// Package kube is the Kubernetes runtime: Deployments, StatefulSets and
// DaemonSets of the host agent's cluster are services (adopted, never
// created), through the cluster's REST API with the administrator's
// kubeconfig (a client certificate or a static token; never client-go,
// never kubectl, never an exec plugin).
package kube

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// errGone is the API's 410: a watch's resourceVersion is too old (list
// again).
var errGone = errors.New("resource version too old")

// client speaks to the cluster's API server.
type client struct {
	cl   cluster
	http *http.Client
}

func newClient(cl cluster) *client {
	tr := &http.Transport{TLSClientConfig: cl.TLS, ForceAttemptHTTP2: true, IdleConnTimeout: 90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 30 * time.Second}
	return &client{cl: cl, http: &http.Client{Transport: tr}}
}

// CallTimeout bounds a request that is not a stream.
const CallTimeout = 30 * time.Second

// maxAnswer bounds an answer that is not a stream.
const maxAnswer = 16 << 20

func (c *client) request(ctx context.Context, method, path, ct string, body []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.cl.Server.String()+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if body == nil {
		req.Body = nil
	}
	req.Header.Set("Accept", "application/json")
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	if c.cl.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.cl.Token)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return nil, fault.User(fault.ServiceFailed, "err.detail.kube.kubernetes_api", map[string]string{"detail": c.cl.Server.Host + ": " + err.Error()}, "kubernetes API %s: %v", c.cl.Server.Host, err)
	}
	return res, nil
}

// call sends a request and reads its JSON answer into out (nil = not
// read): 404 is fault.NotFound, 409 fault.Conflict, 410 errGone, another
// failure fault.ServiceFailed with the API's message.
func (c *client) call(ctx context.Context, method, path, ct string, body []byte, out any) error {
	ctx, cancel := context.WithTimeout(ctx, CallTimeout)
	defer cancel()
	res, err := c.request(ctx, method, path, ct, body)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
	if err != nil {
		return fault.User(fault.ServiceFailed, "err.detail.kube.kubernetes_api_read_the_answer_to", map[string]string{"value": path, "detail": err.Error()}, "kubernetes API: read the answer to %s: %v", path, err)
	}
	if err := status(res.StatusCode, b); err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	if len(b) > maxAnswer {
		return fault.User(fault.ServiceFailed, "err.detail.kube.kubernetes_api_answer_larger_bytes", map[string]string{"path": fmt.Sprint(path), "max": fmt.Sprint(maxAnswer)}, "kubernetes API: the answer to %s is larger than %d bytes", path, maxAnswer)
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fault.User(fault.ServiceFailed, "err.detail.kube.kubernetes_api_unreadable_answer_to", map[string]string{"path": fmt.Sprint(path), "detail": err.Error()}, "kubernetes API: unreadable answer to %s: %v", path, err)
	}
	return nil
}

func (c *client) get(ctx context.Context, path string, out any) error {
	return c.call(ctx, http.MethodGet, path, "", nil, out)
}

// Patch content types.
const (
	mergePatch     = "application/merge-patch+json"
	strategicPatch = "application/strategic-merge-patch+json"
	jsonPatch      = "application/json-patch+json"
)

func (c *client) patch(ctx context.Context, path, ct string, body any, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	return c.call(ctx, http.MethodPatch, path, ct, b, out)
}

// stream opens a GET whose answer is read as it comes (a watch, a log);
// the caller closes the body.
func (c *client) stream(ctx context.Context, path string) (io.ReadCloser, error) {
	res, err := c.request(ctx, http.MethodGet, path, "", nil)
	if err != nil {
		return nil, err
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		defer res.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10))
		return nil, status(res.StatusCode, b)
	}
	return res.Body, nil
}

// apiStatus is the API's Status object (a failure's answer, a watch's
// ERROR event).
type apiStatus struct {
	Message string `json:"message"`
	Reason  string `json:"reason"`
	Code    int    `json:"code"`
}

// status is the error of a failure status (nil for 2xx).
func status(code int, body []byte) error {
	if code >= 200 && code < 300 {
		return nil
	}
	var s apiStatus
	_ = json.Unmarshal(body, &s)
	msg := strings.TrimSpace(s.Message)
	if msg == "" {
		msg = http.StatusText(code)
	}
	switch code {
	case http.StatusBadRequest:
		return fault.User(fault.Invalid, "err.detail.kube.kubernetes_api", map[string]string{"detail": fmt.Sprint(msg)}, "kubernetes API: %s", msg)
	case http.StatusNotFound:
		return fault.User(fault.NotFound, "err.detail.kube.kubernetes_api", map[string]string{"detail": fmt.Sprint(msg)}, "kubernetes API: %s", msg)
	case http.StatusConflict, http.StatusUnprocessableEntity:
		return fault.User(fault.Conflict, "err.detail.kube.kubernetes_api", map[string]string{"detail": fmt.Sprint(msg)}, "kubernetes API: %s", msg)
	case http.StatusGone:
		return errGone
	case http.StatusUnauthorized, http.StatusForbidden:
		return fault.User(fault.ServiceFailed, "err.detail.kube.kubernetes_api_refuses_aircreach_s_credentials", map[string]string{"detail": fmt.Sprintf("%d %s", code, msg)}, "kubernetes API refuses AirCreach's credentials: %d %s", code, msg)
	}
	return fault.User(fault.ServiceFailed, "err.detail.kube.kubernetes_api", map[string]string{"detail": fmt.Sprintf("%d %s", code, msg)}, "kubernetes API: %d %s", code, msg)
}

// meta is the object metadata airctl reads.
type meta struct {
	Name              string            `json:"name"`
	Namespace         string            `json:"namespace,omitempty"`
	UID               string            `json:"uid,omitempty"`
	ResourceVersion   string            `json:"resourceVersion,omitempty"`
	Generation        int64             `json:"generation,omitempty"`
	CreationTimestamp string            `json:"creationTimestamp,omitempty"`
	Labels            map[string]string `json:"labels,omitempty"`
	Annotations       map[string]string `json:"annotations,omitempty"`
	OwnerReferences   []ownerRef        `json:"ownerReferences,omitempty"`
}

type ownerRef struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	UID  string `json:"uid"`
}

type listMeta struct {
	ResourceVersion string `json:"resourceVersion"`
}

// selector is a label selector.
type selector struct {
	MatchLabels      map[string]string `json:"matchLabels,omitempty"`
	MatchExpressions []struct {
		Key      string   `json:"key"`
		Operator string   `json:"operator"`
		Values   []string `json:"values,omitempty"`
	} `json:"matchExpressions,omitempty"`
}

// podTemplate is the part of a pod template airctl reads (the template
// itself travels as raw JSON when a rollout returns to it).
type podTemplate struct {
	Metadata struct {
		Labels      map[string]string `json:"labels,omitempty"`
		Annotations map[string]string `json:"annotations,omitempty"`
	} `json:"metadata"`
	Spec struct {
		Containers []struct {
			Name  string `json:"name"`
			Image string `json:"image"`
			Ports []struct {
				ContainerPort int    `json:"containerPort"`
				HostPort      int    `json:"hostPort"`
				Protocol      string `json:"protocol"`
			} `json:"ports"`
			Env   []struct {
				Name      string `json:"name"`
				ValueFrom *struct {
					ConfigMapKeyRef *struct {
						Name string `json:"name"`
					} `json:"configMapKeyRef"`
					SecretKeyRef *struct {
						Name string `json:"name"`
					} `json:"secretKeyRef"`
				} `json:"valueFrom"`
			} `json:"env"`
			EnvFrom []struct {
				ConfigMapRef *struct {
					Name string `json:"name"`
				} `json:"configMapRef"`
				SecretRef *struct {
					Name string `json:"name"`
				} `json:"secretRef"`
			} `json:"envFrom"`
		} `json:"containers"`
		Volumes []struct {
			HostPath *struct {
				Path string `json:"path"`
			} `json:"hostPath"`
			ConfigMap *struct {
				Name string `json:"name"`
			} `json:"configMap"`
			Secret *struct {
				SecretName string `json:"secretName"`
			} `json:"secret"`
		} `json:"volumes"`
	} `json:"spec"`
}

// workload is a Deployment, StatefulSet or DaemonSet.
type workload struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		Replicas *int            `json:"replicas"`
		Selector selector        `json:"selector"`
		Template json.RawMessage `json:"template"`
	} `json:"spec"`
	Status struct {
		Replicas               int   `json:"replicas"`
		ReadyReplicas          int   `json:"readyReplicas"`
		UpdatedReplicas        int   `json:"updatedReplicas"`
		AvailableReplicas      int   `json:"availableReplicas"`
		ObservedGeneration     int64 `json:"observedGeneration"`
		DesiredNumberScheduled int   `json:"desiredNumberScheduled"`
		NumberReady            int   `json:"numberReady"`
		UpdatedNumberScheduled int   `json:"updatedNumberScheduled"`
		NumberAvailable        int   `json:"numberAvailable"`
	} `json:"status"`
}

func (w workload) template() podTemplate {
	var t podTemplate
	_ = json.Unmarshal(w.Spec.Template, &t)
	return t
}

type workloadList struct {
	Metadata listMeta   `json:"metadata"`
	Items    []workload `json:"items"`
}

// pod is the part of a pod airctl reads.
type pod struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		NodeName   string `json:"nodeName"`
		Containers []struct {
			Name string `json:"name"`
		} `json:"containers"`
	} `json:"spec"`
	Status struct {
		Phase             string `json:"phase"`
		PodIP             string `json:"podIP"`
		StartTime         string `json:"startTime"`
		ContainerStatuses []struct {
			Name         string `json:"name"`
			ContainerID  string `json:"containerID"`
			Ready        bool   `json:"ready"`
			RestartCount int    `json:"restartCount"`
			State        struct {
				Waiting *struct {
					Reason string `json:"reason"`
				} `json:"waiting"`
			} `json:"state"`
		} `json:"containerStatuses"`
	} `json:"status"`
}

type podList struct {
	Items []pod `json:"items"`
}

// hpa is the part of a HorizontalPodAutoscaler airctl reads.
type hpa struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		ScaleTargetRef struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
		} `json:"scaleTargetRef"`
		MinReplicas *int `json:"minReplicas"`
		MaxReplicas int  `json:"maxReplicas"`
	} `json:"spec"`
	Status struct {
		CurrentReplicas int `json:"currentReplicas"`
		DesiredReplicas int `json:"desiredReplicas"`
	} `json:"status"`
}

type hpaList struct {
	Items []hpa `json:"items"`
}

// replicaSet is the part of a ReplicaSet airctl reads: a Deployment's
// revision.
type replicaSet struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		Replicas *int            `json:"replicas"`
		Template json.RawMessage `json:"template"`
	} `json:"spec"`
}

type replicaSetList struct {
	Items []replicaSet `json:"items"`
}

// controllerRevision is a StatefulSet's or DaemonSet's revision.
type controllerRevision struct {
	Metadata meta            `json:"metadata"`
	Revision int64           `json:"revision"`
	Data     json.RawMessage `json:"data"`
}

type controllerRevisionList struct {
	Items []controllerRevision `json:"items"`
}

// service, ingress: related resources (read only, by name).
type kubeService struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		Type     string            `json:"type"`
		Selector map[string]string `json:"selector"`
		Ports    []struct {
			Port     int    `json:"port"`
			Protocol string `json:"protocol"`
			NodePort int    `json:"nodePort"`
		} `json:"ports"`
	} `json:"spec"`
}

type kubeServiceList struct {
	Items []kubeService `json:"items"`
}

type ingress struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		Rules []struct {
			Host string `json:"host"`
			HTTP *struct {
				Paths []struct {
					Path    string `json:"path"`
					Backend struct {
						Service *struct {
							Name string `json:"name"`
						} `json:"service"`
					} `json:"backend"`
				} `json:"paths"`
			} `json:"http"`
		} `json:"rules"`
	} `json:"spec"`
}

type ingressList struct {
	Items []ingress `json:"items"`
}

// podMetrics is a pod's usage (metrics.k8s.io).
type podMetrics struct {
	Containers []struct {
		Usage map[string]string `json:"usage"`
	} `json:"containers"`
}

type podMetricsList struct {
	Items []podMetrics `json:"items"`
}

// watchEvent is one event of a watch stream.
type watchEvent struct {
	Type   string          `json:"type"` // ADDED|MODIFIED|DELETED|BOOKMARK|ERROR
	Object json.RawMessage `json:"object"`
}
