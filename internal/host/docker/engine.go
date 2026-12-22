// Package docker is the Docker runtime: it reads containers and the
// engine's inventory, and starts and stops containers, through the
// Engine API (HTTP over the engine's unix
// socket), never through the docker command.
package docker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/unixhttp"
)

// MinAPI is the oldest Engine API version airctl speaks to Docker: the
// client's types are checked against API 1.41 (the first with one-shot
// stats). MinAPIPodman is Podman's: its compatibility layer promises the
// Docker API 1.40 (and answers one-shot stats there too; measured on
// Podman 5.4.2, docs/spec/acceptance.md).
const (
	MinAPI       = "1.41"
	MinAPIPodman = "1.40"
)

// Engine flavors: the engine behind the API, told by /version.
const (
	FlavorDocker = "docker"
	FlavorPodman = "podman"
)

// PodmanComponent is the name of Podman's entry in /version Components
// (Docker's is "Engine").
const PodmanComponent = "Podman Engine"

// engine is the Engine API client: it negotiates the version once (the
// path prefix /v<T>) and again after a transport failure.
type engine struct {
	socket string
	mu     sync.Mutex
	prefix string // "/v1.44" once negotiated
	flavor string // FlavorDocker or FlavorPodman once /version answered
}

// versionInfo is the engine's /version answer (the fields airctl reads).
type versionInfo struct {
	Version       string
	APIVersion    string `json:"ApiVersion"`
	MinAPIVersion string
	Components    []struct{ Name string }
}

// flavor tells Podman's compatibility layer from Docker by its
// /version Components.
func (v versionInfo) flavor() string {
	for _, c := range v.Components {
		if c.Name == PodmanComponent {
			return FlavorPodman
		}
	}
	return FlavorDocker
}

func (e *engine) client(limit int64) unixhttp.Client {
	return unixhttp.Client{Socket: e.socket, Timeout: 30 * time.Second, Limit: limit}
}

// transport turns a socket failure into its reason.
func (e *engine) transport(err error) error {
	e.mu.Lock()
	e.prefix = ""
	e.mu.Unlock()
	switch {
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return fault.User(fault.ServiceFailed, "err.detail.docker.engine_permission_denied_on", map[string]string{"value": fmt.Sprint(e.socket)}, "docker engine: permission denied on %s", e.socket)
	case errors.Is(err, syscall.ENOENT):
		return fault.User(fault.ServiceFailed, "err.detail.docker.engine_no_socket_at", map[string]string{"value": fmt.Sprint(e.socket)}, "docker engine: no socket at %s", e.socket)
	case errors.Is(err, syscall.ECONNREFUSED):
		return fault.User(fault.ServiceFailed, "err.detail.docker.engine_nothing_listens_on", map[string]string{"value": fmt.Sprint(e.socket)}, "docker engine: nothing listens on %s", e.socket)
	}
	return fault.User(fault.ServiceFailed, "err.detail.docker.engine", map[string]string{"detail": err.Error()}, "docker engine: %v", err)
}

// ping is GET /_ping (unversioned).
func (e *engine) ping(ctx context.Context) error {
	res, err := e.client(1<<10).Do(ctx, http.MethodGet, "/_ping", "", nil)
	if err != nil {
		return e.transport(err)
	}
	return status(res.Status, res.Body)
}

// version reads /version (unversioned), the engine's flavor and the
// target version T = max(MinAPI or MinAPIPodman, MinAPIVersion); T above
// ApiVersion is an engine too old.
func (e *engine) version(ctx context.Context) (versionInfo, string, error) {
	var v versionInfo
	res, err := e.client(64<<10).Do(ctx, http.MethodGet, "/version", "", nil)
	if err != nil {
		return v, "", e.transport(err)
	}
	if err := status(res.Status, res.Body); err != nil {
		return v, "", err
	}
	if err := json.Unmarshal(res.Body, &v); err != nil {
		return v, "", fault.User(fault.ServiceFailed, "err.detail.docker.engine_unreadable_version", map[string]string{"detail": err.Error()}, "docker engine: unreadable /version: %v", err)
	}
	base := MinAPI
	if v.flavor() == FlavorPodman {
		base = MinAPIPodman
	}
	e.mu.Lock()
	e.flavor = v.flavor()
	e.mu.Unlock()
	target, err := negotiate(v.APIVersion, v.MinAPIVersion, base)
	return v, target, err
}

// negotiate picks the API version to speak: max(base, min), refused
// when the engine's highest version (api) is below it.
func negotiate(api, min, base string) (string, error) {
	target := base
	if min != "" {
		if _, ok := parseAPI(min); !ok {
			return "", fault.User(fault.ServiceFailed, "err.detail.docker.engine_unreadable_minapiversion", map[string]string{"minapiversion": fmt.Sprint(min)}, "docker engine: unreadable MinAPIVersion %q", min)
		}
		if older(target, min) {
			target = min
		}
	}
	if _, ok := parseAPI(api); !ok {
		return "", fault.User(fault.ServiceFailed, "err.detail.docker.engine_unreadable_apiversion", map[string]string{"apiversion": fmt.Sprint(api)}, "docker engine: unreadable ApiVersion %q", api)
	}
	if older(api, target) {
		return "", fault.User(fault.ServiceFailed, "err.detail.docker.docker_engine_api_older_api_aircreach", map[string]string{"api": fmt.Sprint(api), "need": fmt.Sprint(target)}, "docker engine API %s is older than API %s AirCreach needs", api, target)
	}
	return target, nil
}

// parseAPI reads "major.minor".
func parseAPI(s string) ([2]int, bool) {
	a, b, ok := strings.Cut(s, ".")
	x, err1 := strconv.Atoi(a)
	y, err2 := strconv.Atoi(b)
	return [2]int{x, y}, ok && err1 == nil && err2 == nil && x >= 0 && y >= 0
}

// older reports a < b (both parse).
func older(a, b string) bool {
	x, _ := parseAPI(a)
	y, _ := parseAPI(b)
	return x[0] < y[0] || x[0] == y[0] && x[1] < y[1]
}

// versioned is path under the negotiated prefix.
func (e *engine) versioned(ctx context.Context, path string) (string, error) {
	e.mu.Lock()
	p := e.prefix
	e.mu.Unlock()
	if p == "" {
		_, t, err := e.version(ctx)
		if err != nil {
			return "", err
		}
		p = "/v" + t
		e.mu.Lock()
		e.prefix = p
		e.mu.Unlock()
	}
	return p + path, nil
}

// get reads a versioned JSON answer into out: 404 is fault.NotFound,
// another failure status fault.ServiceFailed with the engine's message.
func (e *engine) get(ctx context.Context, path string, limit int64, out any) error {
	return e.call(ctx, http.MethodGet, path, nil, nil, 30*time.Second, limit, out)
}

// ActTimeout bounds a container action: a stop waits for the
// container's stop timeout (10 s unless it sets another) before the
// engine kills it.
const ActTimeout = 2 * time.Minute

// post sends a versioned POST without a body (a container action): 304,
// the container already in that state, succeeds like 204.
func (e *engine) post(ctx context.Context, path string) error {
	return e.call(ctx, http.MethodPost, path, nil, nil, ActTimeout, 64<<10, nil)
}

// call sends a versioned request: body (nil = none) as JSON, header
// beside it; the answer (up to limit) goes into out (nil = not read).
// 304 succeeds like 204; 404 is fault.NotFound, another failure status
// fault.ServiceFailed with the engine's message.
func (e *engine) call(ctx context.Context, method, path string, header http.Header, body any, timeout time.Duration, limit int64, out any) error {
	full, err := e.versioned(ctx, path)
	if err != nil {
		return err
	}
	var raw []byte
	ct := ""
	if body != nil {
		if raw, err = json.Marshal(body); err != nil {
			return err
		}
		ct = "application/json"
	}
	res, err := unixhttp.Client{Socket: e.socket, Timeout: timeout, Limit: limit, Header: header}.Do(ctx, method, full, ct, raw)
	if err != nil {
		return e.transport(err)
	}
	if res.Status == http.StatusNotModified {
		return nil
	}
	if err := status(res.Status, res.Body); err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	if res.Cut {
		return fault.User(fault.ServiceFailed, "err.detail.docker.docker_engine_answer_larger_bytes", map[string]string{"path": fmt.Sprint(path), "max": fmt.Sprint(limit)}, "docker engine: the answer to %s is larger than %d bytes", path, limit)
	}
	if err := json.Unmarshal(res.Body, out); err != nil {
		return fault.User(fault.ServiceFailed, "err.detail.docker.engine_unreadable_answer_to", map[string]string{"path": fmt.Sprint(path), "detail": err.Error()}, "docker engine: unreadable answer to %s: %v", path, err)
	}
	return nil
}

// status is the error of a failure status (nil for 2xx).
func status(code int, body []byte) error {
	if code >= 200 && code < 300 {
		return nil
	}
	var m struct {
		Message string `json:"message"`
	}
	_ = json.Unmarshal(body, &m)
	msg := strings.TrimSpace(m.Message)
	if msg == "" {
		msg = http.StatusText(code)
	}
	if code == http.StatusNotFound {
		return fault.User(fault.NotFound, "err.detail.docker.engine", map[string]string{"detail": fmt.Sprint(msg)}, "docker engine: %s", msg)
	}
	return fault.User(fault.ServiceFailed, "err.detail.docker.engine", map[string]string{"detail": fmt.Sprintf("%d %s", code, msg)}, "docker engine: %d %s", code, msg)
}

// upload sends a versioned PUT whose body is a tar archive read as it
// goes (no time limit but ctx: an archive can be large).
func (e *engine) upload(ctx context.Context, path string, body io.Reader) error {
	full, err := e.versioned(ctx, path)
	if err != nil {
		return err
	}
	res, err := unixhttp.Client{Socket: e.socket, Limit: 64 << 10}.Upload(ctx, http.MethodPut, full, "application/x-tar", body)
	if err != nil {
		return e.transport(err)
	}
	return status(res.Status, res.Body)
}

// stream opens a versioned streaming GET (logs, events).
func (e *engine) stream(ctx context.Context, path string) (*http.Response, error) {
	return e.streamWith(ctx, http.MethodGet, path, nil)
}

// streamWith opens a versioned streaming request (a pull's progress)
// with header beside it.
func (e *engine) streamWith(ctx context.Context, method, path string, header http.Header) (*http.Response, error) {
	full, err := e.versioned(ctx, path)
	if err != nil {
		return nil, err
	}
	c := e.client(0)
	c.Header = header
	res, err := c.Stream(ctx, method, full, nil)
	if err != nil {
		return nil, e.transport(err)
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		defer res.Body.Close()
		var b [4 << 10]byte
		n, _ := res.Body.Read(b[:])
		return nil, status(res.StatusCode, b[:n])
	}
	return res, nil
}

// forget drops the negotiated version (the engine restarted).
func (e *engine) forget() {
	e.mu.Lock()
	e.prefix = ""
	e.mu.Unlock()
}

// currentFlavor is the flavor the last /version told ("" before one).
func (e *engine) currentFlavor() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.flavor
}

func idPath(id, rest string) string { return fmt.Sprintf("/containers/%s%s", id, rest) }
