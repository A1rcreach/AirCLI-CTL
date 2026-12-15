package api

import (
	"strings"
	"testing"
)

// decode is how the host agent reads a plan: strict decoding, then Check.
func decode(raw []byte) (Plan, error) {
	var p Plan
	if err := DecodeStrict(raw, &p); err != nil {
		return Plan{}, err
	}
	return p, p.Check()
}

// A plan is decoded strictly: anything the host agent does not know is refused.
func TestIntentEnvelopeStrict(t *testing.T) {
	good := `{"request_id":"r1","idempotency_key":"ctl:20261212T0800-ab","subject":"web","revision":3,
	  "steps":[{"intent":"unit.dropin.apply","target":"web.service","expect":"","payload":{"content":"x"}},{"intent":"service.restart","target":"web"}]}`
	p, err := decode([]byte(good))
	if err != nil || len(p.Steps) != 2 || p.Steps[0].Intent != IntentUnitDropinApply || p.Revision != 3 {
		t.Fatalf("good plan: %+v %v", p, err)
	}
	bad := map[string]string{
		"unknown field":      strings.Replace(good, `"subject"`, `"user":"alice","subject"`, 1),
		"unknown step field": strings.Replace(good, `"target":"web.service","expect"`, `"target":"web.service","role":"admin","expect"`, 1),
		"unknown intent":     strings.Replace(good, "service.restart", "shell.run", 1),
		"read intent":        strings.Replace(good, "service.restart", "state.units", 1),
		"short key":          strings.Replace(good, "ctl:20261212T0800-ab", "k1", 1),
		"bad key":            strings.Replace(good, "ctl:20261212T0800-ab", "ctl:2026 1212/x", 1),
		"no target":          strings.Replace(good, `"target":"web"}`, `"target":""}`, 1),
		"no steps":           `{"request_id":"r1","idempotency_key":"ctl:20261212T0800-ab","subject":"web","steps":[]}`,
		"no request id":      strings.Replace(good, `"request_id":"r1"`, `"request_id":""`, 1),
		"trailing":           good + `{}`,
	}
	for name, raw := range bad {
		if _, err := decode([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	steps := strings.Repeat(`{"intent":"service.start","target":"a"},`, MaxPlanSteps)
	if _, err := decode([]byte(`{"request_id":"r","idempotency_key":"ctl:12345678","subject":"s","steps":[` + steps + `{"intent":"service.start","target":"a"}]}`)); err == nil {
		t.Error("a plan over the step bound was accepted")
	}
	seen := map[Intent]bool{}
	for _, i := range Intents {
		if seen[i] || strings.HasPrefix(string(i), "state.") || strings.HasPrefix(string(i), "events.") {
			t.Errorf("intent %s listed twice or not a machine change", i)
		}
		seen[i] = true
	}
}
