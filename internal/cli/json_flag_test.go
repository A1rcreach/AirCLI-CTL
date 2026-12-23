package cli

import (
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

func serveOK(t *testing.T, sock string, result any) {
	t.Helper()
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		raw, err := api.ReadFrame(c)
		if err != nil {
			return
		}
		var req api.Request
		_ = json.Unmarshal(raw, &req)
		b, _ := json.Marshal(result)
		_ = api.WriteFrame(c, api.Response{ID: req.ID, OK: true, Result: b})
	}()
}

func TestJSONFlagUsesRawResultPath(t *testing.T) {
	t.Parallel()
	sock := filepath.Join(t.TempDir(), "ctl.sock")
	serveOK(t, sock, api.StatusResult{Ports: []int{22}})

	var out strings.Builder
	root := NewRoot(&out, strings.NewReader(""), "en")
	root.SetArgs([]string{"--socket", sock, "--json", "status"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.Contains(got, `"listening_ports"`) || !strings.Contains(got, "22") {
		t.Fatalf("--json status output: %q", got)
	}
	if !strings.HasPrefix(strings.TrimSpace(got), "{") {
		t.Fatalf("--json did not print a JSON object: %q", got)
	}

	sock2 := filepath.Join(t.TempDir(), "ctl.sock")
	serveOK(t, sock2, api.StatusResult{Ports: []int{22}})
	out.Reset()
	root = NewRoot(&out, strings.NewReader(""), "en")
	root.SetArgs([]string{"--socket", sock2, "status"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	human := out.String()
	if strings.HasPrefix(strings.TrimSpace(human), "{") {
		t.Fatalf("human status used JSON path: %q", human)
	}
	if !strings.Contains(human, "22") {
		t.Fatalf("human status missing ports: %q", human)
	}
}
