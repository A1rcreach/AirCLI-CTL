package runtimes

import "testing"

func TestObjectNames(t *testing.T) {
	for _, c := range []struct{ kind, key, want string }{
		{Systemd, UnitKey("nginx.service"), "systemd:nginx.service"},
		{Docker, DockerKey("redis", ""), "docker:container/redis"},
		{Docker, DockerKey("", "webapp"), "docker:compose/webapp"},
		{Docker, DockerKey("ignored", "webapp"), "docker:compose/webapp"},
		{Kube, WorkloadKey("default", "deployment", "web"), "kube:default/deployment/web"},
		{Docker, "", "docker"},
	} {
		if got := Object(c.kind, c.key); got != c.want {
			t.Errorf("Object(%q, %q) = %q, want %q", c.kind, c.key, got, c.want)
		}
	}
}

func TestParseDockerKey(t *testing.T) {
	for _, c := range []struct {
		key, kind, name string
		ok              bool
	}{
		{"compose/webapp", DockerCompose, "webapp", true},
		{"container/redis", DockerContainer, "redis", true},
		{"compose/", "", "", false},
		{"volume/x", "", "", false},
		{"redis", "", "", false},
	} {
		k, n, ok := ParseDockerKey(c.key)
		if k != c.kind || n != c.name || ok != c.ok {
			t.Errorf("ParseDockerKey(%q) = %q %q %v", c.key, k, n, ok)
		}
		if ok && DockerKey(map[bool]string{true: n}[k == DockerContainer], map[bool]string{true: n}[k == DockerCompose]) != c.key {
			t.Errorf("round trip of %q", c.key)
		}
	}
}
