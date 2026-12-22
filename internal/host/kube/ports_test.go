package kube

import (
	"slices"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

func TestObservedPorts(t *testing.T) {
	var b Backend
	cid := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	uid := "11112222-3333-4444-5555-666677778888"
	uidUnderscored := "11112222_3333_4444_5555_666677778888"
	listeners := []spi.Listener{
		// Colliding port held by an unrelated systemd service must NEVER be claimed.
		{Port: 8080, PID: 100, Unit: "secret.service", Cgroup: "/system.slice/secret.service"},
		// Unowned/unknown holder must NEVER be claimed.
		{Port: 8081, PID: 0},
		// Container ID match via systemd scope unit.
		{Port: 9001, PID: 201, Unit: "cri-containerd-" + cid + ".scope"},
		// Pod UID match via systemd cgroup driver slice path.
		{Port: 9002, PID: 202, Cgroup: "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod" + uidUnderscored + ".slice/foo"},
		// Pod UID match via cgroupfs path.
		{Port: 9003, PID: 203, Cgroup: "/kubepods/besteffort/pod" + uid + "/abcdef"},
		// Unrelated pod must NOT match.
		{Port: 9999, PID: 300, Cgroup: "/kubepods/besteffort/podaaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/abcdef"},
	}
	o := spi.Observation{
		Present: true,
		Native: spi.Native{
			Kube: &spi.KubeNative{
				Ready: 1,
				Pods: []spi.KubePod{
					{Name: "web-0", UID: uid, Phase: "Running", ContainerIDs: []string{cid}},
				},
			},
		},
	}
	if got := b.ObservedPorts(spi.Ref{}, o, listeners); !slices.Equal(got, []int{9001, 9002, 9003}) {
		t.Fatalf("got %v, want [9001 9002 9003]", got)
	}
	// Non-running pod must not claim host sockets.
	o.Native.Kube.Pods[0].Phase = "Pending"
	if got := b.ObservedPorts(spi.Ref{}, o, listeners); len(got) != 0 {
		t.Fatalf("pending pod: got %v, want empty", got)
	}
}

func TestStripContainerIDScheme(t *testing.T) {
	if got := stripContainerIDScheme("containerd://abc123"); got != "abc123" {
		t.Fatalf("got %q, want abc123", got)
	}
	if got := stripContainerIDScheme("cri-o://def456"); got != "def456" {
		t.Fatalf("got %q, want def456", got)
	}
	if got := stripContainerIDScheme("raw789"); got != "raw789" {
		t.Fatalf("got %q, want raw789", got)
	}
}
