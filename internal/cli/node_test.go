package cli

import (
	"bytes"
	"encoding/json"
	"net"
	"path/filepath"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

func TestNodeFlagWritesRequestNodeID(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "ctl.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan api.Request, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		raw, err := api.ReadFrame(c)
		if err != nil {
			return
		}
		var req api.Request
		if json.Unmarshal(raw, &req) != nil {
			return
		}
		got <- req
		body, _ := json.Marshal(api.WhoamiResult{Account: "alice", UID: 1000})
		_ = api.WriteFrame(c, api.Response{ID: req.ID, OK: true, Result: body})
	}()
	var out bytes.Buffer
	root := NewRoot(&out, bytes.NewReader(nil), "en")
	root.SetArgs([]string{"--socket", sock, "--node", "spoke-1", "--json", "identity", "whoami"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	req := <-got
	if req.Op != api.OpIdentityWhoami || req.NodeID != "spoke-1" {
		t.Fatalf("request %+v", req)
	}
	if req.Acting != nil {
		t.Fatal("CLI sent Acting")
	}
}

func TestNodeTelemetryStreamSkipsTerminalFrame(t *testing.T) {
	for _, jsonMode := range []bool{false, true} {
		name := "text"
		if jsonMode {
			name = "json"
		}
		t.Run(name, func(t *testing.T) {
			sock := filepath.Join(t.TempDir(), "ctl.sock")
			ln, err := net.Listen("unix", sock)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				raw, err := api.ReadFrame(c)
				if err != nil {
					return
				}
				var req api.Request
				if json.Unmarshal(raw, &req) != nil {
					return
				}
				cpu := 12.5
				var memUsed, memTotal uint64 = 1024, 2048
				snap, _ := json.Marshal(api.NodeTelemetrySnapshot{
					NodeID:        "node-1",
					TimestampUnix: 1735000000,
					CPUPercent:    &cpu,
					MemUsedBytes:  &memUsed,
					MemTotalBytes: &memTotal,
					Online:        true,
				})
				_ = api.WriteFrame(c, api.Response{ID: req.ID, OK: true, More: true, Result: snap})
				term, _ := json.Marshal(api.NodeTelemetrySnapshot{})
				_ = api.WriteFrame(c, api.Response{ID: req.ID, OK: true, More: false, Result: term})
			}()
			var out bytes.Buffer
			root := NewRoot(&out, bytes.NewReader(nil), "en")
			args := []string{"--socket", sock}
			if jsonMode {
				args = append(args, "--json")
			}
			args = append(args, "node", "telemetry", "stream")
			root.SetArgs(args)
			if err := root.Execute(); err != nil {
				t.Fatal(err)
			}
			lines := bytes.Split(bytes.TrimSpace(out.Bytes()), []byte("\n"))
			if len(lines) != 1 {
				t.Fatalf("expected 1 rendered line, got %d: %q", len(lines), out.String())
			}
			if !bytes.Contains(lines[0], []byte("node-1")) {
				t.Fatalf("expected node-1 in output, got %q", out.String())
			}
		})
	}
}
