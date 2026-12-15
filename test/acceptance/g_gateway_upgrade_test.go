//go:build harness

package acceptance

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakecaddy"
)

// gwGet is one request to host's site on the public TLS socket, on its
// own connection.
func gwGet(host, path string) (string, error) {
	c := &http.Client{Timeout: 2 * time.Minute, Transport: &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{ServerName: host, InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", fakecaddy.TLSAddr)
		}}}
	r, err := c.Get("https://" + host + path)
	if err != nil {
		return "", err
	}
	defer r.Body.Close()
	b, err := io.ReadAll(r.Body)
	return string(b), err
}

// replaceGateway puts file in place of the gateway program the way an
// upgrade does: root's copy beside it, renamed over it.
func replaceGateway(t *testing.T, file string) {
	t.Helper()
	next := gwProgram + ".next"
	must("install", "-o", "root", "-g", "root", "-m", "0755", file, next)
	if err := os.Rename(next, gwProgram); err != nil {
		t.Fatal(err)
	}
}

// gwAnswers waits up to 10 s for a new connection to host to be answered
// by the gateway program's version.
func gwAnswers(t *testing.T, host, version string) {
	t.Helper()
	var got string
	for i := 0; i < 100; i++ {
		got, _ = gwGet(host, "/")
		if got == "fakecaddy "+version+" "+host {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("the gateway answers %q, want version %s", got, version)
}

// gwUpgraded waits up to a minute (two polls of the program's file, a
// start and a load) for a running generation that meets cond.
func gwUpgraded(t *testing.T, what string, cond func(api.GatewayStatusResult) bool) api.GatewayStatusResult {
	t.Helper()
	var st api.GatewayStatusResult
	for i := 0; i < 600; i++ {
		st = gwRunningStatus()
		if st.Phase == "running" && cond(st) {
			return gatewayRunningWhere(t, what, cond)
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("the gateway has no %s: %+v", what, st)
	return st
}

// G-UPGRADE: the gateway program's file is replaced: within two of the
// supervisor's polls the next generation starts beside the running one,
// takes what last passed (the TLS site) and becomes current
// (gateway.upgraded); new connections reach it while a request the old
// generation was answering runs to its end within the grace period,
// then the old process exits. A replacement that cannot become ready is
// stopped (gateway.upgrade_failed) and the running generation keeps
// serving; putting the program back is the next upgrade.
func TestG_GatewayUpgrade(t *testing.T) {
	const host = "gwup.example.org"
	importSelfSigned(t, "gwup", host)
	ok(t, "adm1", "gateway", "site", "set", "gwup", "--host", host, "--cert", "gwup", "--route", "/=console", "--yes")
	ok(t, "adm1", "gateway", "apply", "--yes")
	defer func() {
		ok(t, "adm1", "gateway", "site", "delete", "gwup", "--yes")
		ok(t, "adm1", "gateway", "apply", "--yes")
		ok(t, "adm1", "cert", "delete", "gwup", "--yes")
	}()
	gwAnswers(t, host, "1.0.0")
	before := gatewayRunning(t)
	upgraded := eventCount(t, api.EventGatewayUpgraded, "gateway")

	type answer struct {
		body string
		err  error
	}
	slow := make(chan answer, 1)
	go func() {
		b, err := gwGet(host, fakecaddy.SlowPath+"?s=45")
		slow <- answer{b, err}
	}()
	time.Sleep(time.Second) // the request is on the old generation
	replaceGateway(t, filepath.Join(binDir, "airctl-fakecaddy-next"))
	after := gwUpgraded(t, "the handed-over generation", func(st api.GatewayStatusResult) bool { return st.Generation > before.Generation })
	select {
	case a := <-slow:
		t.Fatalf("the slow request ended before the handover: %q %v", a.body, a.err)
	default:
	}
	if after.PID == before.PID || after.Restarts != before.Restarts {
		t.Fatalf("after the handover %+v (before %+v)", after, before)
	}
	gwAnswers(t, host, "1.1.0")
	if n := eventCount(t, api.EventGatewayUpgraded, "gateway"); n != upgraded+1 {
		t.Fatalf("%d gateway.upgraded events, want %d", n, upgraded+1)
	}
	if !exists("/proc/" + strconv.Itoa(before.PID)) {
		t.Fatal("the old generation ended before its request did")
	}
	a := <-slow
	if a.err != nil || !strings.HasSuffix(a.body, "done\n") {
		t.Fatalf("the request on the old generation was cut: %v (%d bytes)", a.err, len(a.body))
	}
	gone(t, before.PID)

	// a replacement that cannot run
	failed := eventCount(t, api.EventGatewayUpgradeFailed, "gateway")
	bad := filepath.Join(t.TempDir(), "bad")
	if err := os.WriteFile(bad, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	replaceGateway(t, bad)
	for i := 0; eventCount(t, api.EventGatewayUpgradeFailed, "gateway") == failed; i++ {
		if i == 120 {
			t.Fatal("no gateway.upgrade_failed after a broken replacement")
		}
		time.Sleep(500 * time.Millisecond)
	}
	if st := gatewayRunning(t); st.PID != after.PID || st.Generation != after.Generation {
		t.Fatalf("the running generation changed: %+v (was %+v)", st, after)
	}
	gwAnswers(t, host, "1.1.0")

	// the program put back
	replaceGateway(t, filepath.Join(binDir, "airctl-fakecaddy"))
	gwUpgraded(t, "the generation of the program put back", func(st api.GatewayStatusResult) bool { return st.Generation > after.Generation && st.PID != after.PID })
	gwAnswers(t, host, "1.0.0")
	gone(t, after.PID)
}
