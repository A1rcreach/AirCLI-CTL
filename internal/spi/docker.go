package spi

import (
	"context"
	"io"
)

// DockerRef is a container: its name and its full 64-hex ID (the ID is
// the container's identity; a container recreated under the same name
// has another).
//
// A compose project is named by Project alone (Name and ID empty): its
// containers are those carrying the project's label.
type DockerRef struct{ Name, ID, Project string }

// ComposeNative is a compose project as its containers' labels and
// inspects report it.
type ComposeNative struct {
	Project     string
	WorkingDir  string
	ConfigFiles []string
	Members     []ComposeMember
}

// ComposeMember is one container of a compose project; Component is
// the compose service it runs.
type ComposeMember struct {
	Component, Name, ID string
	Status, Health      string
	ExitCode            int
	RestartCount        int
	Image, ConfigHash   string
	PID                 uint32
	Ports               []DockerPort
	Mounts              []DockerMount
}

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
	PID          uint32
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

// DockerNetwork carries what a delete confirmation shows: the creation
// time (unix seconds, 0 when the engine does not say), labels, the
// subnets, the containers on it (Users: names, sorted) and whether it is
// one of the engine's own (Builtin).
type DockerNetwork struct {
	ID, Name, Driver, Scope string
	Internal, Builtin       bool
	Created                 int64
	Labels, Options         map[string]string
	Subnets                 []DockerSubnet
	Users                   []string
}

// DockerSubnet is one address pool of a network.
type DockerSubnet struct{ Subnet, Router string }

// DockerVolume carries what a delete confirmation shows: the creation
// time (unix seconds, 0 when the engine does not say), labels, driver
// options and the containers that mount it (Users: names, sorted).
type DockerVolume struct {
	Name, Driver, Scope, Mountpoint string
	Created                         int64
	Labels, Options                 map[string]string
	Users                           []string
}

// DockerInventory lists what the Docker engine holds beside containers.
type DockerInventory interface {
	Images(ctx context.Context) ([]DockerImage, error)
	Networks(ctx context.Context) ([]DockerNetwork, error)
	Volumes(ctx context.Context) ([]DockerVolume, error)
}

// DockerBackupStreamer streams a container's configuration and mount data as a
// deterministic tar (no gzip, no local .tar.gz file) and restores from a tar stream.
type DockerBackupStreamer interface {
	StreamContainerBackup(ctx context.Context, r *Ref, mounts []string, w io.Writer) error
	StreamContainerRestore(ctx context.Context, r *Ref, mounts []string, createJSON []byte, src io.Reader) (*Ref, error)
}
