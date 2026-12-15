package notify

import (
	"strings"
	"testing"
)

func TestValidate(t *testing.T) {
	ok := Draft{Topic: "service.drifted", Severity: Warn, Subject: "web", Title: T("notify.service.drifted.title", "service", "web"), Body: T("notify.service.drifted.body", "drift", "state: running → inactive"), Audience: Audience{Kind: Admins}}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := map[string]func(*Draft){
		"severity":   func(d *Draft) { d.Severity = "loud" },
		"title":      func(d *Draft) { d.Title = Text{} },
		"title key":  func(d *Draft) { d.Title = T("web drifted") },
		"long arg":   func(d *Draft) { d.Title = T("notify.x.title", "service", strings.Repeat("x", MaxArg+1)) },
		"arg name":   func(d *Draft) { d.Title = T("notify.x.title", "Service", "web") },
		"control":    func(d *Draft) { d.Title = T("notify.x.title", "service", "a\x1bb") },
		"body":       func(d *Draft) { d.Body = Text{Args: map[string]string{"a": "b"}} },
		"secret":     func(d *Draft) { d.Body = T("notify.x.body", "drift", "token=abcdef") },
		"audience":   func(d *Draft) { d.Audience = Audience{Kind: Account} },
		"admins+val": func(d *Draft) { d.Audience = Audience{Kind: Admins, Value: "x"} },
		"topic":      func(d *Draft) { d.Topic = "" },
	}
	for name, mut := range bad {
		d := ok
		mut(&d)
		if d.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
