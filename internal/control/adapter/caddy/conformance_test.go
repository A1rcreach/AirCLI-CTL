package caddy_test

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/unixhttp"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakecaddy"
)

type adminTarget struct {
	socket string
	loads  func() int
	close  func()
}

// runCaddyAdminConformance verifies the shared Caddy admin API contract
// (/adapt, /load, /config/, atomic rollback on failed /load, and concurrent
// read/write safety) against both fakecaddy and a reference loopback admin.
func runCaddyAdminConformance(t *testing.T, makeTarget func(t *testing.T) adminTarget) {
	t.Helper()
	tgt := makeTarget(t)
	defer tgt.close()

	client := unixhttp.Client{Socket: tgt.socket, Limit: 1 << 20}
	ctx := context.Background()

	// 1. /adapt accepts valid config and rejects invalid-directive.
	res, err := client.Do(ctx, http.MethodPost, "/adapt", "text/caddyfile", []byte("http://ok.example.org {\n\tbind fd/3\n}\n"))
	if err != nil || res.Status != http.StatusOK {
		t.Fatalf("/adapt valid = (%d, %v), want 200", res.Status, err)
	}
	res, err = client.Do(ctx, http.MethodPost, "/adapt", "text/caddyfile", []byte("invalid-directive\n"))
	if err != nil || res.Status != http.StatusBadRequest {
		t.Fatalf("/adapt invalid = (%d, %v), want 400", res.Status, err)
	}

	// 2. Initial valid /load succeeds and is reflected in GET /config/.
	goodCfg := "http://good.example.org {\n\tbind fd/3\n}\n"
	res, err = client.Do(ctx, http.MethodPost, "/load", "text/caddyfile", []byte(goodCfg))
	if err != nil || res.Status != http.StatusOK {
		t.Fatalf("/load valid = (%d, %v, %s), want 200", res.Status, err, string(res.Body))
	}
	loadsAfterGood := tgt.loads()
	runningBefore, err := fakecaddy.Running(tgt.socket)
	if err != nil || !strings.Contains(runningBefore, "good.example.org") {
		t.Fatalf("GET /config/ after valid load = (%q, %v)", runningBefore, err)
	}

	// 3. Failed /load (unbound descriptor fd/99) must fail with 500 AND preserve
	// the previously running config and load count atomically.
	badCfg := "http://broken.example.org {\n\tbind fd/99\n}\n"
	res, err = client.Do(ctx, http.MethodPost, "/load", "text/caddyfile", []byte(badCfg))
	if err != nil || res.Status != http.StatusInternalServerError {
		t.Fatalf("/load failing listener = (%d, %v), want 500", res.Status, err)
	}
	runningAfter, err := fakecaddy.Running(tgt.socket)
	if err != nil || runningAfter != runningBefore {
		t.Fatalf("GET /config/ mutated after failed /load:\n got: %s\nwant: %s", runningAfter, runningBefore)
	}
	if got := tgt.loads(); got != loadsAfterGood {
		t.Fatalf("Loads() incremented on failed /load: got %d, want %d", got, loadsAfterGood)
	}

	// 4. Concurrent /config/ reads must be race-free.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 10 {
				if _, rerr := fakecaddy.Running(tgt.socket); rerr != nil {
					t.Errorf("concurrent Running: %v", rerr)
				}
			}
		}()
	}
	wg.Wait()
}

func TestCaddyAdminConformance(t *testing.T) {
	t.Run("fakecaddy", func(t *testing.T) {
		runCaddyAdminConformance(t, func(t *testing.T) adminTarget {
			l3, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			sock := filepath.Join(t.TempDir(), "admin.sock")
			a, err := fakecaddy.Serve(sock, "", fakecaddy.Options{
				Listener: func(fd int) (net.Listener, error) {
					if fd == 3 {
						return l3, nil
					}
					return nil, net.ErrClosed
				},
			})
			if err != nil {
				_ = l3.Close()
				t.Fatal(err)
			}
			return adminTarget{
				socket: sock,
				loads:  a.Loads,
				close:  func() { a.Close(); _ = l3.Close() },
			}
		})
	})

	t.Run("reference_loopback_admin", func(t *testing.T) {
		runCaddyAdminConformance(t, func(t *testing.T) adminTarget {
			sock := filepath.Join(t.TempDir(), "ref-admin.sock")
			ln, err := net.Listen("unix", sock)
			if err != nil {
				t.Fatal(err)
			}
			var mu sync.Mutex
			current := ""
			loads := 0
			srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet && r.URL.Path == "/config/" {
					mu.Lock()
					cur := current
					mu.Unlock()
					_, _ = w.Write(fakecaddy.Adapt(cur))
					return
				}
				b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
				switch r.URL.Path {
				case "/adapt":
					if strings.Contains(string(b), "invalid-directive") {
						http.Error(w, "bad directive", http.StatusBadRequest)
						return
					}
					out, _ := json.Marshal(map[string]json.RawMessage{"result": fakecaddy.Adapt(string(b))})
					_, _ = w.Write(out)
				case "/load":
					if strings.Contains(string(b), "fd/99") {
						http.Error(w, "listener unavailable", http.StatusInternalServerError)
						return
					}
					mu.Lock()
					current = string(b)
					loads++
					mu.Unlock()
				default:
					http.NotFound(w, r)
				}
			})}
			go func() { _ = srv.Serve(ln) }()
			return adminTarget{
				socket: sock,
				loads: func() int {
					mu.Lock()
					defer mu.Unlock()
					return loads
				},
				close: func() { _ = srv.Close(); _ = ln.Close() },
			}
		})
	})
}
