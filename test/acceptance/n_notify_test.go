//go:build harness

package acceptance

import (
	"os"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// N-*: the inbox through the real daemon, CLI and local page.

func TestN_1_InboxCLI(t *testing.T) {
	stray := root + "/services/n1stray"
	if err := os.Mkdir(stray, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(stray) })
	ok(t, "adm1", "service", "monitor", "scan")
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
}
