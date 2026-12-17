package api

import "testing"

// Every runtime's object has one spelling, compose projects included (a
// project's reference names no container).
func TestRuntimeRefObject(t *testing.T) {
	for _, c := range []struct {
		ref           RuntimeRef
		object, label string
	}{
		{RuntimeRef{Kind: "systemd", Systemd: &SystemdRef{Unit: "nginx.service"}}, "systemd:nginx.service", "unit nginx.service"},
		{RuntimeRef{Kind: "docker", Docker: &DockerRef{Name: "redis", ID: "abc"}}, "docker:container/redis", "container redis"},
		{RuntimeRef{Kind: "docker", Docker: &DockerRef{Project: "komari"}}, "docker:compose/komari", "compose project komari"},
		{RuntimeRef{Kind: "kube", Kube: &KubeRef{Namespace: "default", Kind: "deployment", Name: "web", UID: "u1"}}, "kube:default/deployment/web", "workload default/deployment/web"},
		{RuntimeRef{Kind: "docker"}, "docker", "docker"},
	} {
		if got := c.ref.Object(); got != c.object {
			t.Errorf("Object() = %q, want %q", got, c.object)
		}
		if got := c.ref.Label(); got != c.label {
			t.Errorf("Label() = %q, want %q", got, c.label)
		}
	}
}
