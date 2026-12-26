package docker

import (
	"context"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

func TestPullFailsWhenProgressExceedsBound(t *testing.T) {
	orig := maxPullProgressBytes
	maxPullProgressBytes = 64
	t.Cleanup(func() { maxPullProgressBytes = orig })

	sock := filepath.Join(t.TempDir(), "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		// Emit valid NDJSON lines whose total size exceeds maxPullProgressBytes (64).
		_, _ = w.Write([]byte(strings.Repeat(`{"status":"Downloading","progress":"50%"}`+"\n", 5)))
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	b := &Backend{Socket: sock}
	err = b.ExtLong(context.Background(), extImagePull, []byte(`{"image":"alpine:latest"}`), nil, func(string) {})
	if !errors.Is(err, fault.ServiceFailed) {
		t.Fatalf("Pull over-limit err = %v, want fault.ServiceFailed", err)
	}
}
