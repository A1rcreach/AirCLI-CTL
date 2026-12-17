package service

// Template is a built-in contract of a managed container: service create
// takes it with a name of its own (anything else may be changed). Every
// template passes Validate as it is (a test holds it); images are
// pinned to a major version, ports bound to the loopback address unless
// the service is meant to be reached, data in bind mounts under the
// service directory (archived by service backup). A template names no
// home: create places it in the root it names, else the default root
// (Normalize).
type Template struct {
	ID          string
	Description string
	Spec        Spec
}

// Templates are the built-in templates, by ID.
func Templates() []Template {
	docker := func(image string, ports []DockerPort, mounts []DockerMount, command ...string) Spec {
		return Spec{Runtime: RuntimeSpec{Kind: RuntimeDocker, Docker: &DockerSpec{Restart: "unless-stopped", Image: image,
			Command: command, Ports: ports, Mounts: mounts}}, Desired: Desired{State: RunRunning, Policy: PolicyReport}, DependsOn: []string{}}
	}
	return []Template{
		{ID: "nginx", Description: "static web site: nginx serving the service's html directory on port 8080",
			Spec: docker("nginx:1.27", []DockerPort{{Container: 80, Host: 8080, Proto: "tcp"}},
				[]DockerMount{{Type: "bind", Source: "html", Target: "/usr/share/nginx/html", ReadOnly: true}})},
		{ID: "redis", Description: "redis 7 for local clients (127.0.0.1:6379), append-only data in the service's data directory",
			Spec: docker("redis:7", []DockerPort{{Container: 6379, Host: 6379, Proto: "tcp", HostIP: "127.0.0.1"}},
				[]DockerMount{{Type: "bind", Source: "data", Target: "/data"}}, "redis-server", "--appendonly", "yes")},
		{ID: "registry", Description: "private image registry (127.0.0.1:5000), images in the service's data directory",
			Spec: docker("registry:2", []DockerPort{{Container: 5000, Host: 5000, Proto: "tcp", HostIP: "127.0.0.1"}},
				[]DockerMount{{Type: "bind", Source: "data", Target: "/var/lib/registry"}})},
	}
}
