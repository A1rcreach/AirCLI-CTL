package spi

import "context"

// DockerRef is a container: its name and its full 64-hex ID (the ID is
// the container's identity; a container recreated under the same name
// has another).
type DockerRef struct{ Name, ID string }

// DockerNative is a container as the Engine API's inspect reports it.
type DockerNative struct {
	ID, Name     string
	Status       string // created|running|paused|restarting|removing|exited|dead
	Health       string // starting|healthy|unhealthy; "" = no health check
	ExitCode     int
	OOMKilled    bool
	RestartCount int
	Restart      string // the engine restarts it: no|always|unless-stopped|on-failure[:N]
	LogDriver    string // json-file|journald|local|…
	Image        string // the image the container was created from, as named
	ImageID      string
	StartedAt    string // RFC 3339
	Ports        []DockerPort
	Mounts       []DockerMount
	Networks     []string
	Labels       map[string]string
}

// DockerPort is one published port.
type DockerPort struct {
	ContainerPort int
	Proto         string // tcp|udp|sctp
	HostIP        string
	HostPort      int
}

// DockerMount is one mount of a container.
type DockerMount struct {
	Type, Source, Destination string // type bind|volume|tmpfs|…
	RW                        bool
}

// DockerImage, DockerNetwork and DockerVolume are rows of the engine's
// image, network and volume lists.
type DockerImage struct {
	ID      string
	Tags    []string
	Size    int64
	Created int64 // unix seconds
}

type DockerNetwork struct{ ID, Name, Driver, Scope string }

type DockerVolume struct{ Name, Driver, Mountpoint string }

// DockerInventory lists what the Docker engine holds beside containers.
type DockerInventory interface {
	Images(ctx context.Context) ([]DockerImage, error)
	Networks(ctx context.Context) ([]DockerNetwork, error)
	Volumes(ctx context.Context) ([]DockerVolume, error)
}
