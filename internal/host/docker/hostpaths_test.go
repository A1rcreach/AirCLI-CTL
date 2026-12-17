package docker

import (
	"slices"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// A container reports its bind and volume mounts; a compose project
// every member's; tmpfs and a gone object report none.
func TestObservedPaths(t *testing.T) {
	var b Backend
	c := spi.Observation{Present: true, Native: spi.Native{Docker: &spi.DockerNative{Name: "web", Mounts: []spi.DockerMount{
		{Type: "bind", Source: "/data/web", RW: true}, {Type: "tmpfs", Destination: "/tmp"}, {Type: "volume", Source: "/var/lib/docker/volumes/v/_data"}}}}}
	got := b.ObservedPaths(c)
	if len(got) != 2 || got[0] != (spi.HostPath{Path: "/data/web", Kind: "bind", Detail: "container web", RW: true}) || got[1].Kind != "volume" {
		t.Fatalf("%+v", got)
	}
	p := spi.Observation{Present: true, Native: spi.Native{Compose: &spi.ComposeNative{Project: "p", Members: []spi.ComposeMember{
		{Name: "p-db-1", Mounts: []spi.DockerMount{{Type: "bind", Source: "/srv/db"}}},
		{Name: "p-web-1", Mounts: []spi.DockerMount{{Type: "bind", Source: "/srv/web"}}}}}}}
	var ps []string
	for _, h := range b.ObservedPaths(p) {
		ps = append(ps, h.Path+"@"+h.Detail)
	}
	if !slices.Equal(ps, []string{"/srv/db@container p-db-1", "/srv/web@container p-web-1"}) {
		t.Fatal(ps)
	}
	c.Present = false
	if len(b.ObservedPaths(c)) != 0 {
		t.Fatal("a gone container")
	}
}
