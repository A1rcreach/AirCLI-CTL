package api

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// The link protocol between the CTL service and the daemon: the CTL
// service renders a business change into a plan — an ordered list of
// machine intents carrying an idempotency key — and the daemon runs the
// whole plan as one journaled operation: every step or none (its undo
// steps roll the done ones back). A plan sent again under the same key
// is not run again; plan.query answers what became of it, so a CTL
// service that stopped between sending a plan and committing its own
// side asks after a restart and finishes (docs/architecture/daemon-spi.md
// §7).
const (
	// OpPlanApply runs a plan (the CTL service's link only).
	OpPlanApply Op = "plan.apply"
	// OpPlanQuery reports the operation a plan's idempotency key started.
	OpPlanQuery Op = "plan.query"
)

// Intent names one machine step of a plan.
type Intent string

// The machine intents a plan may hold.
const (
	IntentServiceRegister  Intent = "service.register"
	IntentServiceForget    Intent = "service.forget"
	IntentUnitDropinApply  Intent = "unit.dropin.apply"
	IntentUnitDropinRemove Intent = "unit.dropin.remove"
	IntentUnitStart        Intent = "unit.start"
	IntentUnitStop         Intent = "unit.stop"
	IntentUnitRestart      Intent = "unit.restart"
	IntentUnitEnable       Intent = "unit.enable"
	IntentUnitDisable      Intent = "unit.disable"
	IntentFilePut          Intent = "file.put"
	IntentFileRemove       Intent = "file.remove"
	IntentCredSeal         Intent = "cred.seal"
	IntentHostUserEnsure   Intent = "host.user.ensure"
	IntentHostUserRemove   Intent = "host.user.remove"
	IntentHostGroupEnsure  Intent = "host.group.ensure"
	IntentHostGroupRemove  Intent = "host.group.remove"
	IntentHostGroupMember  Intent = "host.group.member"
	IntentHostSudoersPut   Intent = "host.sudoers.put"
	IntentSSHSegmentPut    Intent = "ssh.segment.put"
	IntentSshdFragment     Intent = "sshd.fragment.apply"
	IntentProxyApply       Intent = "proxy.apply"
)

// Intents are the intents a plan may hold, in the order of the list in
// daemon-spi.md §7.2.
var Intents = []Intent{IntentServiceRegister, IntentServiceForget, IntentUnitDropinApply, IntentUnitDropinRemove,
	IntentUnitStart, IntentUnitStop, IntentUnitRestart, IntentUnitEnable, IntentUnitDisable, IntentFilePut, IntentFileRemove,
	IntentCredSeal, IntentHostUserEnsure, IntentHostUserRemove, IntentHostGroupEnsure, IntentHostGroupRemove,
	IntentHostGroupMember, IntentHostSudoersPut, IntentSSHSegmentPut, IntentSshdFragment, IntentProxyApply}

// MaxPlanSteps bounds a plan.
const MaxPlanSteps = 64

// Step is one intent of a plan. Expect is the digest the CTL service
// believes the owned object has now ("" for a new object): a different
// one refuses the whole plan (AIR-CONFLICT). The payload is decoded
// strictly by the intent's handler.
type Step struct {
	Intent  Intent          `json:"intent"`
	Target  string          `json:"target"`
	Expect  string          `json:"expect,omitempty"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

// Plan is a business change rendered into machine steps. RequestID is
// the CTL service's request (written to the daemon's exec_log to match
// the two audit layers); Key makes the plan idempotent; Revision is the
// CTL service's version of the object the plan applies, stored by the
// daemon and never interpreted.
type Plan struct {
	RequestID string `json:"request_id"`
	Key       string `json:"idempotency_key"`
	Subject   string `json:"subject"`
	Revision  int64  `json:"revision,omitempty"`
	Steps     []Step `json:"steps"`
}

// PlanQueryParams names a plan by its idempotency key.
type PlanQueryParams struct {
	Key string `json:"idempotency_key"`
}

// PlanStatus is what became of a plan: the journal operation it started
// and its state (planned … committed, rolled_back). ExecSeq is the seq
// of the daemon's audit record of the plan.apply request that ran it, 0
// while there is none.
type PlanStatus struct {
	Key     string `json:"idempotency_key"`
	OpID    string `json:"op_id"`
	State   string `json:"state"`
	ExecSeq int64  `json:"exec_seq"`
	Error   string `json:"error,omitempty"`
}

// WithExecSeq sets the seq of the daemon's audit record of the plan's
// request, unless the status has one (a repeated key reports the first).
func (s PlanStatus) WithExecSeq(seq int64) any {
	if s.ExecSeq == 0 {
		s.ExecSeq = seq
	}
	return s
}

// ValidKey reports whether k is an idempotency key: 8 to 128 characters
// of [A-Za-z0-9._:-] (the CTL service uses "ctl:<request id>").
func ValidKey(k string) bool {
	if len(k) < 8 || len(k) > 128 {
		return false
	}
	for _, c := range k {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == ':' || c == '-') {
			return false
		}
	}
	return true
}

func knownIntent(i Intent) bool {
	for _, k := range Intents {
		if k == i {
			return true
		}
	}
	return false
}

// DecodePlan decodes a plan strictly: unknown fields, unknown intents, a
// bad key, no steps or too many steps, or trailing data refuse it.
func DecodePlan(raw []byte) (Plan, error) {
	var p Plan
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return Plan{}, fmt.Errorf("plan: %w", err)
	}
	if d.More() {
		return Plan{}, fmt.Errorf("plan: trailing data")
	}
	if err := p.Check(); err != nil {
		return Plan{}, err
	}
	return p, nil
}

// Check validates a decoded plan: a good key, a request and a subject,
// 1..MaxPlanSteps steps, each a known intent with a target.
func (p Plan) Check() error {
	if !ValidKey(p.Key) {
		return fmt.Errorf("plan: bad idempotency key")
	}
	if p.RequestID == "" || p.Subject == "" {
		return fmt.Errorf("plan: request_id and subject are required")
	}
	if len(p.Steps) == 0 || len(p.Steps) > MaxPlanSteps {
		return fmt.Errorf("plan: %d steps (1..%d)", len(p.Steps), MaxPlanSteps)
	}
	for i, s := range p.Steps {
		if !knownIntent(s.Intent) {
			return fmt.Errorf("plan: step %d: unknown intent %q", i, s.Intent)
		}
		if s.Target == "" {
			return fmt.Errorf("plan: step %d: no target", i)
		}
	}
	return nil
}

// SshdFragment is the payload of sshd.fragment.apply: the drop-in the CTL
// service rendered.
// UnitDropin is the payload of unit.dropin.apply: the complete drop-in
// (<unit>.d/50-airctl.conf) the CTL service rendered.
type UnitDropin struct {
	Content string `json:"content"`
}

type SshdFragment struct {
	Content string `json:"content"`
}
