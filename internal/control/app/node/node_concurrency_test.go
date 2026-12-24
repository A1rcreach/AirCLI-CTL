package node

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/leak"
)

type stubPeerTunnel struct {
	nodeID string
	closed chan struct{}
	once   sync.Once
	closes atomic.Int64
}

func newStubPeerTunnel(nodeID string) *stubPeerTunnel {
	return &stubPeerTunnel{nodeID: nodeID, closed: make(chan struct{})}
}

func (s *stubPeerTunnel) NodeID() string { return s.nodeID }
func (s *stubPeerTunnel) OpenStream(_ dn.StreamKind) (net.Conn, error) {
	select {
	case <-s.closed:
		return nil, errors.New("tunnel closed")
	default:
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}
}
func (s *stubPeerTunnel) Close() error {
	s.once.Do(func() {
		s.closes.Add(1)
		close(s.closed)
	})
	return nil
}
func (s *stubPeerTunnel) Closed() <-chan struct{} { return s.closed }

// TestConcurrencyTunnelReconnectStormAndCancelConvergence drives concurrent
// Register / Unregister / Kick / KickAll storms alongside cancelled ForwardOp
// calls, asserting superseded tunnels close cleanly and zero goroutines leak.
func TestConcurrencyTunnelReconnectStormAndCancelConvergence(t *testing.T) {
	leak.Check(t)
	reg := NewTunnelRegistry()
	router := &NodeRouter{Tunnels: reg}

	var wg sync.WaitGroup
	var totalClosed atomic.Int64

	for p := range concPeers {
		wg.Add(1)
		go func(peer int) {
			defer wg.Done()
			nodeID := fmt.Sprintf("spoke-%d", peer%4)
			for range concCycles {
				tun := newStubPeerTunnel(nodeID)
				reg.Register(nodeID, tun)
				_, _ = reg.Get(nodeID)
				_ = reg.OnlineIDs()
				if peer%3 == 0 {
					reg.Kick(nodeID)
				} else {
					reg.Unregister(nodeID, tun)
					_ = tun.Close()
				}
				totalClosed.Add(tun.closes.Load())
			}
		}(p)
	}

	for p := range concPeers {
		wg.Add(1)
		go func(peer int) {
			defer wg.Done()
			nodeID := fmt.Sprintf("spoke-%d", peer%4)
			for i := range concCycles {
				ctx, cancel := context.WithCancel(context.Background())
				if i%2 == 0 {
					cancel()
				}
				_ = router.ForwardOp(ctx, nodeID, api.Request{ID: fmt.Sprintf("req-%d-%d", peer, i), Op: api.OpServiceList}, nil)
				cancel()
			}
		}(p)
	}

	wg.Wait()
	reg.KickAll()

	if len(reg.OnlineIDs()) != 0 {
		t.Fatalf("expected 0 online tunnels after KickAll, got %v", reg.OnlineIDs())
	}
	if totalClosed.Load() == 0 {
		t.Fatal("expected superseded/unregistered tunnels to close")
	}
}
