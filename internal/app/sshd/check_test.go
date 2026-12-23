package sshd

import (
	"encoding/json"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	dsshd "github.com/A1rcreach/AirCLI-CTL/internal/sshdconf"
)

func TestCheckRejectsWrongTargetAndBadContent(t *testing.T) {
	t.Parallel()
	m := &Module{}
	if fault.KindOf(m.Check(api.Step{Intent: api.IntentSshdFragment, Target: "other.conf"})) != fault.SafetyCheck {
		t.Fatal("wrong target")
	}
	if fault.KindOf(m.Check(api.Step{Intent: api.IntentSshdFragment, Target: dsshd.DropInName, Expect: "abc"})) != fault.SafetyCheck {
		t.Fatal("expect set")
	}
	bad, _ := json.Marshal(api.SshdFragment{Content: "PubkeyAuthentication yes\n"})
	if fault.KindOf(m.Check(api.Step{Intent: api.IntentSshdFragment, Target: dsshd.DropInName, Payload: bad})) != fault.SafetyCheck {
		t.Fatal("bad content")
	}
	okPayload, _ := json.Marshal(api.SshdFragment{Content: dsshd.Render(map[string]string{"passwordauthentication": "no"})})
	if err := m.Check(api.Step{Intent: api.IntentSshdFragment, Target: dsshd.DropInName, Payload: okPayload}); err != nil {
		t.Fatal(err)
	}
}

func TestFragmentRejectsGarbage(t *testing.T) {
	t.Parallel()
	if _, err := fragment(api.Step{Payload: []byte("{\"content\":1}")}); err == nil {
		t.Fatal("expected error")
	}
}
