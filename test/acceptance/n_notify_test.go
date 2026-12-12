//go:build harness

package acceptance

import (
	"bufio"
	"context"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// N-*: the inbox through the real daemon, CLI and local page.

func TestN_1_InboxCLIAndPage(t *testing.T) {
	stray := root + "/n1stray.txt"
	if err := os.WriteFile(stray, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(stray) })
	ok(t, "adm1", "monitor", "scan")
	var id int64
	waitFor(t, "monitor notification", func() bool {
		l := decode[api.NotifyListResult](t, ok(t, "adm1", "notify", "list", "--unread", "--topic", "monitor.unregistered"))
		for _, n := range l.Notifications {
			if n.Subject == stray {
				id = n.ID
				return true
			}
		}
		return false
	})
	if l := decode[api.NotifyListResult](t, ok(t, "bob", "notify", "list")); len(l.Notifications) != 0 {
		t.Fatalf("bob sees admins notifications: %+v", l)
	}
	if r := decode[api.NotifyMarkResult](t, ok(t, "bob", "notify", "read", "1", "2", "3")); r.Changed != 0 {
		t.Fatal("bob marked admins notifications")
	}
	if w := decode[api.WhoamiResult](t, ok(t, "adm1", "identity", "whoami")); w.Unread == 0 {
		t.Fatal("whoami shows no unread")
	}
	ok(t, "adm1", "notify", "read", "--all")
	if c := decode[api.NotifyCountResult](t, ok(t, "adm1", "notify", "count")); c.Unread != 0 || c.Total == 0 {
		t.Fatalf("count after read --all: %+v", c)
	}
	_ = id

	// the page: unprivileged, loopback, one-time link
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd := exec.CommandContext(ctx, "runuser", "-u", "adm1", "--", "/usr/local/bin/airctl", "ui")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8"}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	link := strings.TrimSpace(strings.TrimPrefix(line, "open "))
	if !strings.HasPrefix(link, "http://127.0.0.1:") {
		t.Fatalf("link %q", link)
	}
	base := link[:strings.Index(link, "/login")]
	noRedirect := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(u string, ck *http.Cookie) *http.Response {
		t.Helper()
		req, _ := http.NewRequest("GET", u, nil)
		if ck != nil {
			req.AddCookie(ck)
		}
		r, err := noRedirect.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r
	}
	if r := get(base+"/api/count", nil); r.StatusCode != 401 {
		t.Fatalf("no token: %d", r.StatusCode)
	}
	r := get(link, nil)
	if r.StatusCode != 303 || len(r.Cookies()) != 1 {
		t.Fatalf("login: %d", r.StatusCode)
	}
	ck := r.Cookies()[0]
	if r := get(link, nil); r.StatusCode != 401 {
		t.Fatalf("link reused: %d", r.StatusCode)
	}
	if r := get(base+"/api/count", ck); r.StatusCode != 200 {
		t.Fatalf("count via page: %d", r.StatusCode)
	}
	if ps, _ := exec.Command("ps", "-o", "user=", "-C", "airctl").Output(); !strings.Contains(string(ps), "adm1") {
		t.Fatalf("page process not running as the caller: %s", ps)
	}
}
