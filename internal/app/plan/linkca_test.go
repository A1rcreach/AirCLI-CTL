package plan

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

type fakeCA struct{ serial string }

func (fakeCA) IssuedPath() string            { return "/secrets/linkca/issued.json" }
func (f fakeCA) CurrentSerial(string) string { return f.serial }
func (fakeCA) CheckRequest(csr string) error {
	if csr != "good" {
		return fault.User(fault.Invalid, "err.detail.node.bad_request", nil, "bad request")
	}
	return nil
}
func (fakeCA) SignRemote(string, string) error { return nil }
func (fakeCA) Revoke(string) (bool, error)     { return true, nil }

type fakeRotator struct{ serial string }

func (f *fakeRotator) Rotate(expect string, before func() error) error {
	if expect != f.serial {
		return fault.User(fault.Conflict, "err.detail.plan.changed", nil, "changed")
	}
	return before()
}
func (*fakeRotator) Bundle() string { return "/aircreach/.airctl/secrets/channels/link.pem" }

// The link CA's targets: ctl takes linkca.issue without a payload and
// only with the CTL link configured; remote/<name> needs a valid request
// for linkca.issue and none for linkca.revoke.
func TestLinkCACheck(t *testing.T) {
	csr, _ := json.Marshal(api.LinkCAIssue{CSR: "good"})
	bad, _ := json.Marshal(api.LinkCAIssue{CSR: "bad"})
	with := &LinkCA{CA: fakeCA{}, CTL: &fakeRotator{}}
	without := &LinkCA{CA: fakeCA{}}
	for _, c := range []struct {
		name string
		l    *LinkCA
		s    api.Step
		ok   bool
	}{
		{"ctl issue", with, api.Step{Intent: api.IntentLinkCAIssue, Target: "ctl"}, true},
		{"ctl with payload", with, api.Step{Intent: api.IntentLinkCAIssue, Target: "ctl", Payload: csr}, false},
		{"ctl revoke", with, api.Step{Intent: api.IntentLinkCARevoke, Target: "ctl"}, false},
		{"ctl not configured", without, api.Step{Intent: api.IntentLinkCAIssue, Target: "ctl"}, false},
		{"remote issue", with, api.Step{Intent: api.IntentLinkCAIssue, Target: "remote/r1", Payload: csr}, true},
		{"remote without request", with, api.Step{Intent: api.IntentLinkCAIssue, Target: "remote/r1"}, false},
		{"remote bad request", with, api.Step{Intent: api.IntentLinkCAIssue, Target: "remote/r1", Payload: bad}, false},
		{"remote revoke", with, api.Step{Intent: api.IntentLinkCARevoke, Target: "remote/r1"}, true},
		{"remote revoke with payload", with, api.Step{Intent: api.IntentLinkCARevoke, Target: "remote/r1", Payload: csr}, false},
		{"the entry", with, api.Step{Intent: api.IntentLinkCAIssue, Target: "remote"}, false},
		{"no CA", &LinkCA{}, api.Step{Intent: api.IntentLinkCAIssue, Target: "ctl"}, false},
	} {
		if err := c.l.Check(c.s); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// A serial that changed since the plan was made is a conflict before
// anything is backed up or written.
func TestLinkCARunConflict(t *testing.T) {
	l := &LinkCA{CA: fakeCA{serial: "aa"}, CTL: &fakeRotator{serial: "aa"}}
	for _, s := range []api.Step{
		{Intent: api.IntentLinkCAIssue, Target: "ctl", Expect: "bb"},
		{Intent: api.IntentLinkCARevoke, Target: "remote/r1", Expect: "bb"},
	} {
		if _, err := l.Run(context.Background(), nil, s); fault.KindOf(err) != fault.Conflict {
			t.Errorf("%s %s: %v", s.Intent, s.Target, err)
		}
	}
}
