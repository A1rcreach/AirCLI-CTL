package world

import (
	"fmt"
	"net"
	"path/filepath"
	"sync"
	"time"

	ctlport "github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakecaddy"
)

// gatewayObserver is what hears the world's gateway process: the CTL
// service's gateway module (procsup.Observer's reports of a ready and an
// ended generation).
type gatewayObserver interface {
	Started(gen uint64, pid int)
	Exited(gen uint64, pid int, status string)
}

// Gateway is the world's gateway process, standing in for the CTL
// service's supervisor (port.GatewayProcess): every generation is a
// fakecaddy on its own admin socket in the test's directory, started
// from the startup configuration only, serving its sites' TLS on its own
// loopback listener (the generation's Verify address) and reading the
// placed files from the world's files.
type Gateway struct {
	w        *World
	dir      string
	obs      gatewayObserver
	mu       sync.Mutex
	gen      uint64
	admin    *fakecaddy.Admin
	gg       ctlport.GatewayGeneration
	started  time.Time
	restarts int
	last     string
}

// startup is a generation's startup configuration (what caddy.Runtime
// writes: the admin endpoint on the generation's socket, no site).
func startup(admin string) string {
	return "{\n\tadmin unix/" + admin + "|0600\n\tpersist_config off\n\tauto_https off\n}\n"
}

// Start starts the next generation and reports it ready.
func (g *Gateway) Start() ctlport.GatewayGeneration {
	t := g.w.T
	t.Helper()
	g.mu.Lock()
	if g.admin != nil {
		g.mu.Unlock()
		t.Fatal("the gateway's generation still runs")
	}
	g.gen++
	n := g.gen
	if n > 1 {
		g.restarts++
	}
	sock := filepath.Join(g.dir, fmt.Sprintf("gw-%d.sock", n))
	ls := map[int]net.Listener{}
	for _, fd := range []int{3, 4, 5} {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			g.mu.Unlock()
			t.Fatal(err)
		}
		ls[fd] = l
	}
	admin, err := fakecaddy.Serve(sock, startup(sock), fakecaddy.Options{
		// the placed files are in the world's files
		ReadFile: func(p string) ([]byte, error) { b, _, err := g.w.Files.ReadFile(p, 1<<20); return b, err },
		Listener: func(fd int) (net.Listener, error) {
			if l := ls[fd]; l != nil {
				return l, nil
			}
			return nil, fmt.Errorf("descriptor %d is not open", fd)
		}})
	if err != nil {
		g.mu.Unlock()
		t.Fatal(err)
	}
	g.admin, g.started = admin, time.Now()
	g.gg = ctlport.GatewayGeneration{Number: n, PID: 10000 + int(n), Admin: sock, Verify: ls[5].Addr().String()}
	gg, obs := g.gg, g.obs
	g.mu.Unlock()
	if obs != nil {
		obs.Started(gg.Number, gg.PID)
	}
	return gg
}

// Crash ends the running generation with status and reports it.
func (g *Gateway) Crash(status string) {
	g.mu.Lock()
	a, gg, obs := g.admin, g.gg, g.obs
	g.admin, g.last = nil, status
	g.mu.Unlock()
	if a == nil {
		return
	}
	_ = a.Close()
	if obs != nil {
		obs.Exited(gg.Number, gg.PID, status)
	}
}

// Restart is a crash followed by the next generation.
func (g *Gateway) Restart() ctlport.GatewayGeneration {
	g.Crash("signal: killed")
	return g.Start()
}

// Admin is the running generation's fakecaddy (nil: none runs).
func (g *Gateway) Admin() *fakecaddy.Admin {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.admin
}

func (g *Gateway) close() {
	g.mu.Lock()
	a := g.admin
	g.admin = nil
	g.mu.Unlock()
	if a != nil {
		_ = a.Close()
	}
}

// Current is the ready generation.
func (g *Gateway) Current() (ctlport.GatewayGeneration, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.gg, g.admin != nil
}

// Status is the stand-in supervisor's state.
func (g *Gateway) Status() ctlport.GatewayProcessStatus {
	g.mu.Lock()
	defer g.mu.Unlock()
	st := ctlport.GatewayProcessStatus{Phase: "backoff", Generation: g.gen, Restarts: g.restarts, LastExit: g.last, Sandbox: "world"}
	if g.admin != nil {
		st.Phase, st.PID, st.StartedAt = "running", g.gg.PID, g.started.Unix()
	}
	return st
}
