package docker

import (
	"slices"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

func TestObservedPortsDockerPodmanComposeAndHostNet(t *testing.T) {
	var b Backend
	id1 := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	id2 := "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	listeners := []spi.Listener{
		{Port: 8080, PID: 4001, Unit: "docker.service"},                       // engine unit proxy for published HostPort
		{Port: 8081, PID: 4002, Comm: "rootlesskit"},                          // rootless Docker proxy
		{Port: 8082, PID: 4003, Unit: "user@1000.service", Comm: "pasta"},     // rootless Podman proxy
		{Port: 8083, PID: 0},                                                  // unknown holder (PID 0): MUST be rejected
		{Port: 8084, PID: 4004, Unit: "", Comm: "mystery"},                    // unknown comm: MUST be rejected
		{Port: 8085, PID: 4005, Unit: "secret.service", Comm: "pasta"},        // spoofed comm under foreign .service: MUST be rejected
		{Port: 8086, PID: 4006, Unit: "docker-aaaaaaaaaaaaaaaa.scope"},        // foreign container scope: MUST be rejected
		{Port: 9001, PID: 5001, Unit: "docker-" + id1 + ".scope"},             // host-net docker container
		{Port: 9004, PID: 5004, Cgroup: "/docker/" + id1},                     // cgroupfs path without systemd unit
		{Port: 9002, PID: 5002, Unit: "libpod-" + id2[:12] + ".scope"},        // podman short-ID scope
		{Port: 9003, PID: 5003, Unit: "unrelated.scope"},                      // PID match
		{Port: 22, PID: 1, Unit: "init.scope"},                                // unrelated host sshd
		{Port: 9999, PID: 8888, Unit: "docker-aaaaaaaaaaaaaaaa.scope"},        // another container
	}

	// 1. Running single container: only listener-verified published TCP HostPorts + host-net scope/cgroup + PID.
	// Port 8087 is declared as published HostPort but NOT present in listeners -> MUST NOT be claimed.
	c := spi.Observation{
		Present: true,
		Native: spi.Native{
			Docker: &spi.DockerNative{
				ID:     id1,
				Status: "running",
				PID:    5003,
				Ports: []spi.DockerPort{
					{ContainerPort: 80, Proto: "tcp", HostPort: 8080},
					{ContainerPort: 81, Proto: "tcp", HostPort: 8081},
					{ContainerPort: 82, Proto: "tcp", HostPort: 8082},
					{ContainerPort: 83, Proto: "tcp", HostPort: 8083},
					{ContainerPort: 84, Proto: "tcp", HostPort: 8084},
					{ContainerPort: 85, Proto: "tcp", HostPort: 8085},
					{ContainerPort: 86, Proto: "tcp", HostPort: 8086},
					{ContainerPort: 87, Proto: "tcp", HostPort: 8087}, // absent from kernel listeners
					{ContainerPort: 53, Proto: "udp", HostPort: 5353}, // UDP excluded
				},
			},
		},
	}
	if got := b.ObservedPorts(spi.Ref{}, c, listeners); !slices.Equal(got, []int{8080, 8081, 8082, 9001, 9003, 9004}) {
		t.Fatalf("docker container: got %v, want [8080 8081 8082 9001 9003 9004]", got)
	}

	// 2. Stopped container reports no ports.
	c.Native.Docker.Status = "exited"
	if got := b.ObservedPorts(spi.Ref{}, c, listeners); len(got) != 0 {
		t.Fatalf("stopped container: got %v, want empty", got)
	}

	// 3. Compose project aggregates only running members (including podman libpod scope).
	comp := spi.Observation{
		Present: true,
		Native: spi.Native{
			Compose: &spi.ComposeNative{
				Project: "shop",
				Members: []spi.ComposeMember{
					{ID: id1, Status: "running", Ports: []spi.DockerPort{{ContainerPort: 80, Proto: "tcp", HostPort: 8080}}},
					{ID: id2, Status: "running"},
					{ID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Status: "exited", Ports: []spi.DockerPort{{ContainerPort: 9999, Proto: "tcp", HostPort: 9999}}},
				},
			},
		},
	}
	if got := b.ObservedPorts(spi.Ref{}, comp, listeners); !slices.Equal(got, []int{8080, 9001, 9002, 9004}) {
		t.Fatalf("compose project: got %v, want [8080 9001 9002 9004]", got)
	}
}
