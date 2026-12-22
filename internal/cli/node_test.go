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
