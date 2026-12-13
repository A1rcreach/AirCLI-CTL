package notify

import (
	"strings"
	"testing"
)

func TestValidate(t *testing.T) {
	ok := Draft{Topic: "reconcile.drift", Severity: Warn, Subject: "web", Title: "web drifted", Body: "state: running → inactive", Audience: Audience{Kind: Admins}}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := map[string]func(*Draft){
		"severity":   func(d *Draft) { d.Severity = "loud" },
		"title":      func(d *Draft) { d.Title = strings.Repeat("x", MaxTitle+1) },
		"control":    func(d *Draft) { d.Title = "a\x1bb" },
		"body":       func(d *Draft) { d.Body = strings.Repeat("x", MaxBody+1) },
		"secret":     func(d *Draft) { d.Body = "token=abcdef" },
		"audience":   func(d *Draft) { d.Audience = Audience{Kind: User} },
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
