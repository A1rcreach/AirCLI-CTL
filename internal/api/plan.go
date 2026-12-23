package api

import (
	"encoding/json"
	"fmt"
	"reflect"
)

// The link protocol between the control service and the host agent: the control
// service renders a business change into a plan — an ordered list of
// machine intents carrying an idempotency key — and the host agent runs the
// whole plan as one journaled operation: every step or none (its undo
// steps roll the done ones back). A plan sent again under the same key
// is not run again; plan.query answers what became of it, so a control
// service that stopped between sending a plan and committing its own
// side asks after a restart and finishes (docs/architecture/daemon-spi.md
// §7).
const (
	// OpPlanApply runs a plan (the control service's link only).
	OpPlanApply Op = "plan.apply"
	// OpPlanQuery reports the operation a plan's idempotency key started.
	OpPlanQuery Op = "plan.query"
)

// Intent names one machine step of a plan.
type Intent string

// The machine intents a plan may hold: each one has a plan executor
// (an intent is declared together with its first user; daemon-spi.md
// §7.2 lists the planned ones).
const (
	IntentServiceRegister  Intent = "service.register"
	IntentServiceForget    Intent = "service.forget"
	IntentServiceBackup    Intent = "service.backup"
	IntentUnitDropinApply  Intent = "unit.dropin.apply"
	IntentUnitDropinRemove Intent = "unit.dropin.remove"
	IntentServiceStart     Intent = "service.start"
	IntentServiceStop      Intent = "service.stop"
	IntentServiceRestart   Intent = "service.restart"
	IntentServiceReload    Intent = "service.reload"
	IntentServiceEnable    Intent = "service.enable"
	IntentServiceDisable   Intent = "service.disable"
	IntentRuntimeStart     Intent = "runtime.start"
	IntentProcessStop      Intent = "process.stop"
	IntentServiceExt       Intent = "service.ext"
	IntentHostUserEnsure   Intent = "host.user.ensure"
	IntentHostUserRemove   Intent = "host.user.remove"
	IntentHostGroupEnsure  Intent = "host.group.ensure"
	IntentHostGroupRemove  Intent = "host.group.remove"
	IntentHostGroupMember  Intent = "host.group.member"
	IntentHostSudoersPut   Intent = "host.sudoers.put"
	IntentSSHKeysApply     Intent = "ssh.keys.apply"
	IntentSSHKeysGenerate  Intent = "ssh.keys.generate"
	IntentSSHKeysCleanup   Intent = "ssh.keys.cleanup"
	IntentSecretSeal       Intent = "secret.version.seal"
	IntentSecretRemove     Intent = "secret.version.remove"
	IntentCredSeal         Intent = "cred.seal"
	IntentSshdFragment     Intent = "sshd.fragment.apply"
	IntentLinkCAIssue      Intent = "linkca.issue"
	IntentLinkCARevoke     Intent = "linkca.revoke"
	IntentCertKeyImport    Intent = "cert.key.import"
	IntentCertInstall      Intent = "cert.install"
	IntentCertRemove       Intent = "cert.remove"
)

// Intents are the intents a plan may hold, in the order of the list in
// daemon-spi.md §7.2.
var Intents = []Intent{IntentServiceRegister, IntentServiceForget, IntentServiceBackup, IntentUnitDropinApply, IntentUnitDropinRemove,
	IntentServiceStart, IntentServiceStop, IntentServiceRestart, IntentServiceReload, IntentServiceEnable, IntentServiceDisable, IntentRuntimeStart, IntentProcessStop, IntentServiceExt, IntentHostUserEnsure, IntentHostUserRemove,
	IntentHostGroupEnsure, IntentHostGroupRemove, IntentHostGroupMember, IntentHostSudoersPut, IntentSSHKeysApply, IntentSSHKeysGenerate,
	IntentSSHKeysCleanup, IntentSecretSeal, IntentSecretRemove, IntentCredSeal, IntentSshdFragment,
	IntentLinkCAIssue, IntentLinkCARevoke,
	IntentCertKeyImport, IntentCertInstall, IntentCertRemove}

// MaxPlanSteps bounds a plan.
const MaxPlanSteps = 64

// Step is one intent of a plan. Expect is the digest the control service
// believes the owned object has now ("" for a new object): a different
// one refuses the whole plan (AIR-CONFLICT). The payload is decoded
// strictly by the intent's handler.
type Step struct {
	Intent  Intent          `json:"intent" audit:"keep"`
	Target  string          `json:"target" audit:"keep"`
	Expect  string          `json:"expect,omitempty" audit:"keep"`
	Payload json.RawMessage `json:"payload,omitempty" audit:"plan"`
}

// Plan is a business change rendered into machine steps. RequestID is
// the control service's request (written to the host agent's exec_log to match
// the two audit layers); Key makes the plan idempotent; Revision is the
// control service's version of the object the plan applies, stored by the
// host agent and never interpreted. Target is the resource the CTL request
// was about (its audit target, "service:web"): the host agent's exec_log
// records the plan under it.
type Plan struct {
	RequestID string `json:"request_id" audit:"keep"`
	Key       string `json:"idempotency_key" audit:"keep"`
	Subject   string `json:"subject" audit:"keep"`
	Target    string `json:"target,omitempty" audit:"keep"`
	Revision  int64  `json:"revision,omitempty" audit:"keep"`
	Steps     []Step `json:"steps" audit:"plan"`
}

// AuditTarget is the target the host agent's audit records the plan under.
func (p *Plan) AuditTarget() string { return p.Target }

// CarriesPlaintext reports whether the plan holds secret plaintext in a
// registered sensitive step payload: it may travel only on the unix
// link, whose peer the kernel vouches for (mutual TLS joins with the
// certificate module); TCP with the shared secret is refused.
func (p *Plan) CarriesPlaintext() bool {
	for _, s := range p.Steps {
		if _, ok := planPayloadRedactors[s.Intent]; ok {
			return true
		}
	}
	return false
}

// Plaintext is a request whose params may hold secret plaintext.
type Plaintext interface{ CarriesPlaintext() bool }

// Redacted is the form of a plan that is persisted and hashed into the
// audit log: the value of every secret.version.seal step and the key of
// every cert.key.import step are gone (no
// digest of it either: a low-entropy value could be guessed from one).
func (p *Plan) Redacted() any {
	out := *p
	out.Steps = make([]Step, len(p.Steps))
	for i, s := range p.Steps {
		if redact, ok := planPayloadRedactors[s.Intent]; ok {
			s.Payload = redact(s.Payload)
		}
		out.Steps[i] = s
	}
	return out
}

type planPayloadRedactor func(json.RawMessage) json.RawMessage

var planPayloadTypes = map[Intent]reflect.Type{}

var planPayloadRedactors = map[Intent]planPayloadRedactor{
	IntentSecretSeal:    registerPlanPayload(IntentSecretSeal, redactedSecretSeal),
	IntentCertKeyImport: registerPlanPayload(IntentCertKeyImport, redactedCertKeyImport),
}

// PlanPayloadTypes lists the plan payloads whose fields are part of the
// audit-redaction contract. The generator and contract tests use this to
// ensure every secret-bearing plan payload is covered.
func PlanPayloadTypes() map[Intent]reflect.Type {
	out := make(map[Intent]reflect.Type, len(planPayloadTypes))
	for intent, t := range planPayloadTypes {
		out[intent] = t
	}
	return out
}

func registerPlanPayload[T any](intent Intent, redact func(*T) T) planPayloadRedactor {
	planPayloadTypes[intent] = reflect.TypeFor[T]()
	return redactPayload(redact)
}

func redactPayload[T any](redact func(*T) T) planPayloadRedactor {
	return func(raw json.RawMessage) json.RawMessage {
		var value T
		if err := json.Unmarshal(raw, &value); err != nil {
			return nil
		}
		out, err := json.Marshal(redact(&value))
		if err != nil {
			return nil
		}
		return out
	}
}

// PlanQueryParams names a plan by its idempotency key.
type PlanQueryParams struct {
	Key string `json:"idempotency_key"`
}

// PlanStatus is what became of a plan: the journal operation it started
// and its state (planned … committed, rolled_back). ExecSeq is the seq
// of the host agent's audit record of the plan.apply request that ran it, 0
// while there is none.
type PlanStatus struct {
	Key     string `json:"idempotency_key"`
	OpID    string `json:"op_id"`
	State   string `json:"state"`
	ExecSeq int64  `json:"exec_seq"`
	Error   string `json:"error,omitempty"`
	// Steps are the applied steps and the machine objects each wrote
	// (only in the reply of the run that applied them).
	Steps []StepResult `json:"steps,omitempty"`
}

// StepResult is one applied step of a plan.
type StepResult struct {
	Intent  Intent   `json:"intent"`
	Target  string   `json:"target"`
	Objects []string `json:"objects,omitempty"`
}

// WithExecSeq sets the seq of the host agent's audit record of the plan's
// request, unless the status has one (a repeated key reports the first).
func (s PlanStatus) WithExecSeq(seq int64) any {
	if s.ExecSeq == 0 {
		s.ExecSeq = seq
	}
	return s
}

// ValidKey reports whether k is an idempotency key: 8 to 128 characters
// of [A-Za-z0-9._:-] (the control service uses "ctl:<request id>").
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

// Check validates a decoded plan: a good key, a request and a subject,
// 1..MaxPlanSteps steps, each a known intent with a target.
func (p Plan) Check() error {
	if !ValidKey(p.Key) {
		return ErrorText(CodeInvalid, Detail("err.detail.host.plan_bad_key"), "plan: bad idempotency key")
	}
	if p.RequestID == "" || p.Subject == "" {
		return ErrorText(CodeInvalid, Detail("err.detail.host.plan_request_subject"), "plan: request_id and subject are required")
	}
	if len(p.Steps) == 0 || len(p.Steps) > MaxPlanSteps {
		return ErrorText(CodeInvalid, Detail("err.detail.host.plan_step_count", "n", fmt.Sprint(len(p.Steps)), "max", fmt.Sprint(MaxPlanSteps)), fmt.Sprintf("plan: %d steps (1..%d)", len(p.Steps), MaxPlanSteps))
	}
	for i, s := range p.Steps {
		if !knownIntent(s.Intent) {
			return ErrorText(CodeInvalid, Detail("err.detail.host.plan_unknown_intent", "step", fmt.Sprint(i), "intent", string(s.Intent)), fmt.Sprintf("plan: step %d: unknown intent %q", i, s.Intent))
		}
		if s.Target == "" {
			return ErrorText(CodeInvalid, Detail("err.detail.host.plan_no_target", "step", fmt.Sprint(i)), fmt.Sprintf("plan: step %d: no target", i))
		}
	}
	return nil
}

// UnitDropin is the payload of unit.dropin.apply: the complete drop-in
// (<unit>.d/50-airctl.conf) the control service rendered. The host agent writes
// its fixed base unit beside it when the unit has no fragment.
type UnitDropin struct {
	Content string `json:"content"`
}

// ProcessStop is the payload of process.stop (target: the service the
// process is handed over to; expect: "<pid>:<start>"): the environment
// variables a rollback starts the process again with.
type ProcessStop struct {
	Env []string `json:"env"`
}

// ServiceRegistration is the payload of service.register (target: the
// service name): the machine facts the host agent keeps of a service, and
// the directories to ensure. It carries no contract: the host agent watches,
// observes and backs up from these facts only.
type ServiceRegistration struct {
	// Home and Group place the service directory in a managed service
	// root (<root path>/[<group>/]<name>; "" for a service without a
	// directory).
	Home  string `json:"home,omitempty"`
	Group string `json:"group,omitempty"`
	// Dir is the service directory the control service placed the
	// service in (from state.host's roots) and rendered its artifact
	// against; the host agent refuses a registration its own roots place
	// elsewhere ("" for a service without a directory).
	Dir    string     `json:"dir,omitempty"`
	Origin string     `json:"origin"` // managed|adopted|registered
	Ref    RuntimeRef `json:"ref"`    // the object in its runtime
	// Installed is whether the control service has installed airctl's
	// artifact on the unit (the host agent watches installed units).
	Installed bool  `json:"installed"`
	Revision  int64 `json:"revision"` // the control service's revision of the service (stored, never interpreted)
	// RunUser/RunGroup is the account the service runs as (backups are
	// taken as it); "" when the control service does not know it.
	RunUser  string `json:"run_user"`
	RunGroup string `json:"run_group"`
	// Program is the absolute program the unit runs ("" if none).
	Program string         `json:"program"`
	Monitor MonitorTargets `json:"monitor"`
	// Dirs are subdirectories of the service directory (relative paths,
	// parents first) the host agent ensures, owned by the ops group; the root,
	// group and service directories are always ensured for a service with a
	// directory (managed, adopted). Created ones go again on rollback.
	Dirs []string `json:"dirs"`
}

// MonitorTargets is what the host agent's monitor attributes to a service.
type MonitorTargets struct {
	// Enabled is whether the service's behavior is checked (its external
	// dependencies and declared paths); coverage of directories holds
	// either way.
	Enabled bool     `json:"enabled"`
	Paths   []string `json:"paths"`
	// Anchors are the paths derived from the runtime object (a compose
	// project's working directory, a container's bind sources).
	Anchors      []string `json:"anchors"`
	Ports        []int    `json:"ports"`
	ExternalDeps []string `json:"external_deps"`
}

// ServiceBackup is the payload of service.backup (target: the service
// name): the archive file to write under the service's backup directory,
// a name the control service chose. The host agent archives the service directory
// as the registered run identity.
type ServiceBackup struct {
	Archive string `json:"archive"`
}

// SshdFragment is the payload of sshd.fragment.apply: the drop-in the control
// service rendered.
type SshdFragment struct {
	Content string `json:"content"`
}

// HostUser is the payload of host.user.ensure (target: the user): a user
// that does not exist is created as Kind (validate.KindHuman, KindBot or
// KindSystem); then its login shell is set to Shell when given.
type HostUser struct {
	Kind  string `json:"kind"`
	Shell string `json:"shell,omitempty"`
}

// HostMember is the payload of host.group.member (target: the group):
// User is made a member (Present) or not.
type HostMember struct {
	User    string `json:"user"`
	Present bool   `json:"present"`
}

// HostSudoers is the payload of host.sudoers.put (target: the user): the
// user's sudoers drop-in is written (Present; its one line is fixed by
// the host agent) or removed. Slot selects an isolated drop-in namespace:
// "" manages the permanent drop-in (/etc/sudoers.d/airctl-<user>);
// "jit" manages the temporary JIT drop-in (/etc/sudoers.d/airctl-jit-<user>).
type HostSudoers struct {
	Present bool   `json:"present"`
	Slot    string `json:"slot,omitempty"`
}

// SSHKeysDelta is the payload of ssh.keys.apply (target: the user; expect:
// the digest of the user's authorized_keys as read, "" when empty): Add
// appends public key lines, Enable and Disable flip airctl-disabled
// entries, Remove drops entries (by fingerprint). The active keys after
// the step differ from before by exactly these keys.
type SSHKeysDelta struct {
	Add     []string `json:"add"`
	Enable  []string `json:"enable"`
	Disable []string `json:"disable"`
	Remove  []string `json:"remove"`
}

// SSHKeysGenerate is the payload of ssh.keys.generate (target: the user;
// expect as for ssh.keys.apply): the host agent generates a key pair whose
// private half stays in its generated keys directory (.airctl/secrets/keys) (in the
// user's subdirectory, named File), and
// adds the public half (with Comment) to the user's authorized_keys.
type SSHKeysGenerate struct {
	File    string `json:"file"`
	Comment string `json:"comment"`
}

// SecretMaxValue bounds a secret value.
const SecretMaxValue = 64 << 10

// SecretSeal is the payload of secret.version.seal (target: the secret's
// name): the host agent encrypts Value with systemd-creds into the version's
// file (secretref.VersionPath under its service secrets directory), which must not
// exist yet, and proves it decrypts. Value is sensitive: it is redacted
// (Plan.Redacted) before the plan is persisted or audited.
type SecretSeal struct {
	Version int    `json:"version" audit:"keep"`
	Value   []byte `json:"value,omitempty" audit:"drop"`
}

// CredSeal is the payload of cred.seal (target: <owner>/<name>): the
// host agent seals a value with systemd-creds into the credential file the
// layout derives from the target (<root>/.airctl/secrets/creds/<owner>/<name>.cred,
// owned cred-file). Generate is the one source so far: the host agent draws
// Bytes random bytes and seals them at once, so the value never leaves
// it. Expect "" requires that no file exists yet; otherwise it is the
// sha256 of the ciphertext the step replaces. The undo removes the new
// ciphertext or restores the replaced one; neither needs the value.
type CredSeal struct {
	Generate *CredGenerate `json:"generate"`
}

// CredGenerate is the generate source of cred.seal.
type CredGenerate struct {
	Bytes int `json:"bytes"`
}

// Bounds of a generated credential.
const (
	CredGenerateMin = 16
	CredGenerateMax = 64
)

// The control service's master key: the host agent seals it (cred.seal generate)
// into <root>/.airctl/secrets/creds/airctl/ctl-master.cred and the CTL unit's drop-in
// loads it with LoadCredentialEncrypted=ctl-master:<file>.
const (
	CTLMasterKeyOwner = "airctl"
	CTLMasterKey      = "ctl-master"
	CTLMasterKeyNext  = "ctl-master-next"
	CTLMasterKeySize  = 32
)

// MasterKeyDropIn renders the CTL unit's drop-in that loads the master
// key from its sealed file current and, during a rotation, the next key
// from next ("" outside a rotation).
func MasterKeyDropIn(current, next string) string {
	s := "[Service]\nLoadCredentialEncrypted=" + CTLMasterKey + ":" + current + "\n"
	if next != "" {
		s += "LoadCredentialEncrypted=" + CTLMasterKeyNext + ":" + next + "\n"
	}
	return s
}

// SecretRemove is the payload of secret.version.remove (target: the
// secret's name): the host agent deletes the version's file, unless a unit
// drop-in refers to it (conflict); the ciphertext is kept as the undo.
type SecretRemove struct {
	Version int `json:"version"`
}
