package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/i18n"
)

// The service list's OBJECT is the object's one spelling
// (api.RuntimeRef.Object) on every runtime: a compose project shows its
// project, never an empty container name.
func TestServiceListObject(t *testing.T) {
	var out bytes.Buffer
	e := &env{out: &out, cat: i18n.For("en")}
	e.renderServices([]api.ServiceInfo{
		{Name: "web", Origin: "managed", Ref: api.RuntimeRef{Kind: "systemd", Systemd: &api.SystemdRef{Unit: "airctl-web.service"}}},
		{Name: "cache", Origin: "managed", Ref: api.RuntimeRef{Kind: "docker", Docker: &api.DockerRef{Name: "cache", ID: strings.Repeat("a", 64)}}},
		{Name: "komari", Origin: "registered", Auto: true, Ref: api.RuntimeRef{Kind: "docker", Docker: &api.DockerRef{Project: "komari"}}},
	})
	got := out.String()
	for _, want := range []string{"systemd:airctl-web.service", "docker:container/cache", "docker:compose/komari"} {
		if !strings.Contains(got, want) {
			t.Errorf("OBJECT %q missing:\n%s", want, got)
		}
	}
	for _, line := range strings.Split(got, "\n") {
		for _, f := range strings.Fields(line) {
			if f == "docker:" {
				t.Errorf("an empty docker object: %q", line)
			}
		}
	}
}

// The roots table marks the default root and the builtin ones apart: the
// default can move off the builtin root.
func TestRootsTableFlags(t *testing.T) {
	var out bytes.Buffer
	e := &env{out: &out, cat: i18n.For("en")}
	e.rootsTable([]api.ServiceRoot{
		{Name: "services", Path: "/aircreach/services", Pattern: "{service}", Mode: "managed", Builtin: true},
		{Name: "server", Path: "/aircreach/server", Pattern: "{service}", Mode: "managed", Default: true},
		{Name: "both", Path: "/aircreach/both", Pattern: "{service}", Mode: "managed", Default: true, Builtin: true},
	})
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 4 || !strings.HasSuffix(lines[0], "FLAGS") {
		t.Fatalf("table:\n%s", out.String())
	}
	for i, want := range []string{"builtin", "default", "default,builtin"} {
		if f := strings.Fields(lines[i+1]); f[len(f)-1] != want {
			t.Errorf("row %d flags %q, want %q", i, f[len(f)-1], want)
		}
	}
}

func TestServiceStatusAndShowListeningPorts(t *testing.T) {
	var out bytes.Buffer
	e := &env{out: &out, cat: i18n.For("en")}
	// Declared ports empty, actual listening ports non-empty.
	e.renderServiceStatus(api.ServiceInfo{
		Name:           "api",
		Origin:         "registered",
		Ref:            api.RuntimeRef{Kind: "docker", Docker: &api.DockerRef{Name: "api", ID: strings.Repeat("b", 64)}},
		ListeningPorts: []int{8080, 9090},
	})
	got := out.String()
	if !strings.Contains(got, "listening_ports: [8080 9090]") {
		t.Fatalf("service status missing listening_ports:\n%s", got)
	}

	out.Reset()
	e.renderServiceStatus(api.ServiceInfo{
		Name:           "api",
		Origin:         "registered",
		Ref:            api.RuntimeRef{Kind: "docker", Docker: &api.DockerRef{Name: "api", ID: strings.Repeat("b", 64)}},
		Ports:          []int{80},
		ListeningPorts: []int{8080},
	})
	got = out.String()
	if !strings.Contains(got, "ports: [80]") || !strings.Contains(got, "listening_ports: [8080]") {
		t.Fatalf("service status missing declared or listening ports:\n%s", got)
	}

	out.Reset()
	e.renderServiceShow(api.ServiceShowResult{
		Info: api.ServiceInfo{
			Name:           "api",
			Origin:         "registered",
			Ref:            api.RuntimeRef{Kind: "docker", Docker: &api.DockerRef{Name: "api", ID: strings.Repeat("b", 64)}},
			Revision:       3,
			Ports:          []int{80},
			ListeningPorts: []int{8080},
		},
		Plain: true,
	})
	got = out.String()
	if !strings.Contains(got, "ports: [80]") || !strings.Contains(got, "listening_ports: [8080]") {
		t.Fatalf("service show missing declared or listening ports:\n%s", got)
	}

	out.Reset()
	e.renderServiceShow(api.ServiceShowResult{
		Info: api.ServiceInfo{
			Name:           "api",
			Origin:         "registered",
			Ref:            api.RuntimeRef{Kind: "docker", Docker: &api.DockerRef{Name: "api", ID: strings.Repeat("b", 64)}},
			Revision:       3,
			ListeningPorts: []int{8080},
		},
		Plain: true,
	})
	got = out.String()
	hasDeclaredPortsLine := false
	for _, line := range strings.Split(got, "\n") {
		if strings.HasPrefix(line, "ports:") {
			hasDeclaredPortsLine = true
		}
	}
	if hasDeclaredPortsLine || !strings.Contains(got, "listening_ports: [8080]") {
		t.Fatalf("service show (empty declared ports) mismatch:\n%s", got)
	}
}
