package api

// Op names one API operation.
type Op string

const (
	OpWhoami Op = "system.whoami"
	OpHealth Op = "system.health"
	OpStatus Op = "status.get"
	OpEvents Op = "events.list"

	OpServiceCreate         Op = "service.create"
	OpServiceUpdate         Op = "service.update"
	OpServiceEnable         Op = "service.enable"
	OpServiceShow           Op = "service.show"
	OpServiceDelete         Op = "service.delete"
	OpServiceInstall        Op = "service.install"
	OpServiceStart          Op = "service.start"
	OpServiceStop           Op = "service.stop"
	OpServiceRestart        Op = "service.restart"
	OpServiceDisable        Op = "service.disable"
	OpServiceUninstall      Op = "service.uninstall"
	OpServiceList           Op = "service.list"
	OpServiceStatus         Op = "service.status"
	OpServiceLogs           Op = "service.logs"
	OpServiceUnit           Op = "service.unit"
	OpServiceBackup         Op = "service.backup"
	OpServiceAdopt          Op = "service.adopt"
	OpServiceRestore        Op = "service.restore"
	OpServiceRegister       Op = "service.register"
	OpServiceApproveRunAs   Op = "service.approve_run_as"
	OpServiceRevokeRunAs    Op = "service.revoke_run_as"
	OpServiceApproveSandbox Op = "service.approve_sandbox"
	OpServiceRevokeSandbox  Op = "service.revoke_sandbox"
	OpServiceSetDesired     Op = "service.set_desired"

	OpReconcilePlan  Op = "reconcile.plan"
	OpReconcileApply Op = "reconcile.apply"
	OpSecretSet      Op = "secret.set"
	OpSecretRotate   Op = "secret.rotate"
	OpSecretList     Op = "secret.list"
	OpSecretShow     Op = "secret.show"
	OpSecretDelete   Op = "secret.delete"
	OpSecretPrune    Op = "secret.prune"
	// OpReconcileStatus reads the persisted drift of the last pass.
	OpReconcileStatus Op = "reconcile.status"
	// OpReconcileCorrect is issued only by the daemon's reconciler (an
	// internal subject); policy refuses it to every external caller.
	OpReconcileCorrect Op = "reconcile.correct"

	OpNotifyList        Op = "notify.list"
	OpNotifyCount       Op = "notify.count"
	OpNotifyMarkRead    Op = "notify.mark_read"
	OpNotifyMarkUnread  Op = "notify.mark_unread"
	OpNotifyMarkAllRead Op = "notify.mark_all_read"

	OpMonitorItems    Op = "monitor.items"
	OpMonitorFindings Op = "monitor.findings"
	OpMonitorScan     Op = "monitor.scan"
	OpMonitorCheck    Op = "monitor.check"

	OpUserCreate     Op = "user.create"
	OpUserDelete     Op = "user.delete"
	OpUserDisable    Op = "user.disable"
	OpUserEnable     Op = "user.enable"
	OpUserList       Op = "user.list"
	OpUserShow       Op = "user.show"
	OpUserGrantSudo  Op = "user.grant_sudo"
	OpUserRevokeSudo Op = "user.revoke_sudo"

	OpGroupCreate       Op = "group.create"
	OpGroupDelete       Op = "group.delete"
	OpGroupAddMember    Op = "group.add_member"
	OpGroupRemoveMember Op = "group.remove_member"
	OpGroupList         Op = "group.list"

	OpKeyList     Op = "key.list"
	OpKeyAdd      Op = "key.add"
	OpKeyDisable  Op = "key.disable"
	OpKeyEnable   Op = "key.enable"
	OpKeyRevoke   Op = "key.revoke"
	OpKeyRotate   Op = "key.rotate"
	OpKeyGenerate Op = "key.generate"
	OpKeyCleanup  Op = "key.cleanup"

	OpSshdShow Op = "sshd.show"
	OpSshdSet  Op = "sshd.set"

	OpAptInstall Op = "apt.install"

	OpAuditList   Op = "audit.list"
	OpAuditVerify Op = "audit.verify"
	OpAuditAnchor Op = "audit.anchor"

	OpPolicyShow           Op = "policy.show"
	OpPolicySetAdminGroups Op = "policy.set_admin_groups"
	OpPolicySetAdminUsers  Op = "policy.set_admin_users"
	OpPolicyGrant          Op = "policy.grant"
	OpPolicyRevoke         Op = "policy.revoke"
	OpPolicyExplain        Op = "policy.explain"
)

// Spec describes an operation's params type and nature.
type Spec struct {
	New   func() any // returns a pointer to a zero params value
	Write bool       // mutates state; must have a journal recoverer unless Local
	// Local writes touch only the module's own bookkeeping tables (no
	// host effect): serialized and audited, but not journaled.
	Local  bool
	Stream bool // may send several responses
	// Sensitive params carry a secret value: they implement Redactor and
	// only their redacted form is ever hashed, logged or journaled.
	Sensitive bool
}

func p[T any]() func() any { return func() any { return new(T) } }

// Ops is the complete operation table. Anything not listed is rejected.
var Ops = map[Op]Spec{
	OpWhoami: {New: p[Empty]()},
	OpHealth: {New: p[Empty]()},
	OpStatus: {New: p[Empty]()},
	OpEvents: {New: p[EventsParams](), Stream: true},

	OpServiceCreate:         {New: p[ServiceCreateParams](), Write: true},
	OpServiceUpdate:         {New: p[ServiceUpdateParams](), Write: true},
	OpServiceEnable:         {New: p[NameParams](), Write: true},
	OpServiceShow:           {New: p[NameParams]()},
	OpServiceDelete:         {New: p[NameParams](), Write: true},
	OpServiceInstall:        {New: p[NameParams](), Write: true},
	OpServiceStart:          {New: p[NameParams](), Write: true},
	OpServiceStop:           {New: p[NameParams](), Write: true},
	OpServiceRestart:        {New: p[NameParams](), Write: true},
	OpServiceDisable:        {New: p[NameParams](), Write: true},
	OpServiceUninstall:      {New: p[NameParams](), Write: true},
	OpServiceList:           {New: p[ServiceListParams]()},
	OpServiceStatus:         {New: p[NameParams]()},
	OpServiceLogs:           {New: p[ServiceLogsParams]()},
	OpServiceUnit:           {New: p[NameParams]()},
	OpServiceBackup:         {New: p[NameParams](), Write: true},
	OpServiceAdopt:          {New: p[ServiceAdoptParams](), Write: true},
	OpServiceRestore:        {New: p[NameParams](), Write: true},
	OpServiceRegister:       {New: p[ServiceRegisterParams](), Write: true},
	OpServiceApproveRunAs:   {New: p[ApproveRunAsParams](), Write: true},
	OpServiceRevokeRunAs:    {New: p[NameParams](), Write: true},
	OpServiceApproveSandbox: {New: p[ApproveSandboxParams](), Write: true},
	OpServiceRevokeSandbox:  {New: p[NameParams](), Write: true},
	OpServiceSetDesired:     {New: p[ServiceSetDesiredParams](), Write: true},

	OpSecretSet:    {New: p[SecretSetParams](), Write: true, Sensitive: true},
	OpSecretRotate: {New: p[SecretSetParams](), Write: true, Sensitive: true},
	OpSecretList:   {New: p[Empty]()},
	OpSecretShow:   {New: p[NameParams]()},
	OpSecretDelete: {New: p[NameParams](), Write: true},
	OpSecretPrune:  {New: p[NameParams](), Write: true},

	OpReconcilePlan:    {New: p[ReconcilePlanParams]()},
	OpReconcileApply:   {New: p[ReconcileApplyParams](), Write: true},
	OpReconcileStatus:  {New: p[ReconcilePlanParams]()},
	OpReconcileCorrect: {New: p[ReconcileCorrectParams](), Write: true},

	OpNotifyList:        {New: p[NotifyListParams]()},
	OpNotifyCount:       {New: p[Empty]()},
	OpNotifyMarkRead:    {New: p[NotifyIDsParams](), Write: true, Local: true},
	OpNotifyMarkUnread:  {New: p[NotifyIDsParams](), Write: true, Local: true},
	OpNotifyMarkAllRead: {New: p[Empty](), Write: true, Local: true},

	OpMonitorItems:    {New: p[MonitorItemsParams]()},
	OpMonitorFindings: {New: p[MonitorFindingsParams]()},
	OpMonitorScan:     {New: p[Empty](), Write: true, Local: true},
	OpMonitorCheck:    {New: p[MonitorCheckParams]()},

	OpUserCreate:     {New: p[UserCreateParams](), Write: true},
	OpUserDelete:     {New: p[NameParams](), Write: true},
	OpUserDisable:    {New: p[NameParams](), Write: true},
	OpUserEnable:     {New: p[NameParams](), Write: true},
	OpUserList:       {New: p[UserListParams]()},
	OpUserShow:       {New: p[NameParams]()},
	OpUserGrantSudo:  {New: p[NameParams](), Write: true},
	OpUserRevokeSudo: {New: p[NameParams](), Write: true},

	OpGroupCreate:       {New: p[NameParams](), Write: true},
	OpGroupDelete:       {New: p[NameParams](), Write: true},
	OpGroupAddMember:    {New: p[GroupMemberParams](), Write: true},
	OpGroupRemoveMember: {New: p[GroupMemberParams](), Write: true},
	OpGroupList:         {New: p[Empty]()},

	OpKeyList:     {New: p[KeyListParams]()},
	OpKeyAdd:      {New: p[KeyAddParams](), Write: true},
	OpKeyDisable:  {New: p[KeyRefParams](), Write: true},
	OpKeyEnable:   {New: p[KeyRefParams](), Write: true},
	OpKeyRevoke:   {New: p[KeyRefParams](), Write: true},
	OpKeyRotate:   {New: p[KeyRotateParams](), Write: true},
	OpKeyGenerate: {New: p[KeyGenerateParams](), Write: true},
	OpKeyCleanup:  {New: p[UserParams](), Write: true},

	OpSshdShow: {New: p[Empty]()},
	OpSshdSet:  {New: p[SshdSetParams](), Write: true},

	OpAptInstall: {New: p[AptInstallParams](), Write: true},

	OpAuditList:   {New: p[AuditListParams]()},
	OpAuditVerify: {New: p[Empty]()},
	OpAuditAnchor: {New: p[Empty]()},

	OpPolicyShow:           {New: p[Empty]()},
	OpPolicySetAdminGroups: {New: p[PolicyGroupsParams](), Write: true},
	OpPolicySetAdminUsers:  {New: p[PolicyUsersParams](), Write: true},
	OpPolicyGrant:          {New: p[PolicyGrantParams](), Write: true},
	OpPolicyRevoke:         {New: p[PolicyRevokeParams](), Write: true},
	OpPolicyExplain:        {New: p[PolicyExplainParams]()},
}

// ---- params ----

type Empty struct{}

type NameParams struct {
	Name string `json:"name"`
}

type UserParams struct {
	User string `json:"user"`
}

type EventsParams struct {
	Since  int64 `json:"since"`
	Limit  int   `json:"limit"`
	Follow bool  `json:"follow"`
}

// ServiceSpec is the service contract (docs/architecture/modules.md §1.3);
// it carries only secret:// references, never secret values.
type ServiceSpec struct {
	Name        string              `json:"name"`
	Kind        string              `json:"kind"`
	Description string              `json:"description"`
	Backend     string              `json:"backend"` // systemd (default) | nohup (registered only)
	Run         RunIdentity         `json:"run"`
	Exec        ServiceExec         `json:"exec"`
	Unit        ServiceUnit         `json:"unit"`
	Credentials []ServiceCredential `json:"credentials"`
	Monitor     ServiceMonitor      `json:"monitor"`
	Desired     DesiredState        `json:"desired"`
	DependsOn   []string            `json:"depends_on"` // reserved: stored and shown, not enforced
}

type RunIdentity struct {
	User  string `json:"user"`
	Group string `json:"group"`
}

type ServiceExec struct {
	Argv       []string          `json:"argv"`
	WorkingDir string            `json:"working_dir"`
	Env        map[string]string `json:"env"`
	EnvPaths   map[string]string `json:"env_paths"`
}

type ServiceUnit struct {
	Name           string   `json:"name"`
	Restart        string   `json:"restart"`
	RestartSec     int      `json:"restart_sec"`
	Hardening      string   `json:"hardening"`
	ReadWritePaths []string `json:"read_write_paths"`
}

type ServiceCredential struct {
	Name    string `json:"name"`
	Ref     string `json:"ref"`
	Deliver string `json:"deliver"`
}

type ServiceMonitor struct {
	Paths        []string `json:"paths"`
	Ports        []int    `json:"ports"`
	Containers   []string `json:"containers"`
	ExternalDeps []string `json:"external_deps"`
}

// ServiceCreateParams creates a managed service from a contract.
type ServiceCreateParams struct {
	ServiceSpec
}

// ServiceUpdateParams replaces the contract of a managed or adopted
// service. Revision, when set, must be the current one (CAS).
type ServiceUpdateParams struct {
	Spec     ServiceSpec `json:"spec"`
	Revision int64       `json:"revision"`
}

type ServiceListParams struct {
	All bool `json:"all"`
}

type ServiceLogsParams struct {
	Name  string `json:"name"`
	Lines int    `json:"lines"`
}

type ServiceAdoptParams struct {
	Unit string `json:"unit"`
	Name string `json:"name"`
	Kind string `json:"kind"`
}

type ServiceRegisterParams struct {
	Name         string      `json:"name"`
	Kind         string      `json:"kind"`
	Backend      string      `json:"backend"` // systemd (default) | nohup
	Unit         string      `json:"unit"`
	Run          RunIdentity `json:"run"` // optional; checked by reconcile when set
	Ports        []int       `json:"ports"`
	Paths        []string    `json:"paths"`
	Containers   []string    `json:"containers"`
	ExternalDeps []string    `json:"external_deps"`
	Note         string      `json:"note"`
}

// DesiredState is the declared runtime state of a service.
type DesiredState struct {
	State   string `json:"state"`   // running|stopped ("" for a registration without unit)
	Enabled *bool  `json:"enabled"` // null = not checked (registrations)
	Policy  string `json:"policy"`  // report|apply|auto
}

// ServiceSetDesiredParams replaces the desired state of a service.
type ServiceSetDesiredParams struct {
	Name    string       `json:"name"`
	Desired DesiredState `json:"desired"`
}

type ReconcilePlanParams struct {
	Services []string `json:"services"` // empty = every reconciled service
}

type ReconcileApplyParams struct {
	PlanID string `json:"plan_id"`
}

type ApproveRunAsParams struct {
	Name   string `json:"name"`
	User   string `json:"user"`
	Group  string `json:"group"`
	Reason string `json:"reason"`
}

type ApproveSandboxParams struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

type UserCreateParams struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

type UserListParams struct {
	Kind  string `json:"kind"`
	Group string `json:"group"`
}

type GroupMemberParams struct {
	Group string `json:"group"`
	User  string `json:"user"`
}

type KeyListParams struct {
	User string `json:"user"`
}

type KeyAddParams struct {
	User      string `json:"user"`
	PublicKey string `json:"public_key"`
	Name      string `json:"name"`
}

type KeyRefParams struct {
	User        string `json:"user"`
	Fingerprint string `json:"fingerprint"`
}

type KeyRotateParams struct {
	User           string `json:"user"`
	OldFingerprint string `json:"old_fingerprint"`
	PublicKey      string `json:"public_key"`
}

type KeyGenerateParams struct {
	User string `json:"user"`
	Name string `json:"name"`
}

type SshdSetParams struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type AptInstallParams struct {
	Package string `json:"package"`
}

type AuditListParams struct {
	Limit int `json:"limit"`
}

type PolicyGroupsParams struct {
	Groups []string `json:"groups"`
}

type PolicyUsersParams struct {
	Users []string `json:"users"`
}

// ReconcileCorrectParams names the service and the auto-permitted actions
// the reconciler wants to execute.
type ReconcileCorrectParams struct {
	Name    string   `json:"name"`
	Actions []string `json:"actions"`
}

// ServiceSelector narrows a group grant.
type ServiceSelector struct {
	Names     []string `json:"names"`
	Kinds     []string `json:"kinds"`
	PlainOnly bool     `json:"plain_only"`
}

// PolicyGrantParams delegates service operations to a group. The grant
// covers only plain services unless AllowPrivileged is set explicitly.
type PolicyGrantParams struct {
	Group           string   `json:"group"`
	Ops             []string `json:"ops"`
	Services        []string `json:"services"`
	Kinds           []string `json:"kinds"`
	AllowPrivileged bool     `json:"allow_privileged"`
	Note            string   `json:"note"`
}

type PolicyRevokeParams struct {
	ID int64 `json:"id"`
}

// PolicyExplainParams asks how policy decides op for a subject (As:
// another user, admin only; empty = the caller) on a resource (a service,
// user or key owner name, depending on the op).
type PolicyExplainParams struct {
	As       string `json:"as"`
	Op       string `json:"op"`
	Resource string `json:"resource"`
}

// ---- results ----

type WhoamiResult struct {
	UID    uint32   `json:"uid"`
	User   string   `json:"user"`
	Groups []string `json:"groups"`
	Role   string   `json:"role"`
	Unread int64    `json:"unread"` // unread notifications
}

type HealthResult struct {
	Operations   int64  `json:"operations"`
	Failed       int64  `json:"failed"`
	Unfinished   int64  `json:"unfinished"`
	Drift        int    `json:"drift"`
	AuditRecords int64  `json:"audit_records"`
	AuditChain   string `json:"audit_chain"`
	Services     int    `json:"services"`
}

type ServiceInfo struct {
	Name        string        `json:"name"`
	Kind        string        `json:"kind"`
	Origin      string        `json:"origin"`
	Backend     string        `json:"backend"`
	Unit        string        `json:"unit"`
	Installed   bool          `json:"installed"`
	Revision    int64         `json:"revision"`
	RunAs       string        `json:"run_as"`
	Privileged  bool          `json:"privileged"`
	ActiveState string        `json:"active_state,omitempty"`
	SubState    string        `json:"sub_state,omitempty"`
	FileState   string        `json:"unit_file_state,omitempty"`
	NRestarts   uint32        `json:"n_restarts,omitempty"`
	Drift       []string      `json:"drift,omitempty"` // drifted fields (see reconcile.plan)
	Desired     *DesiredState `json:"desired,omitempty"`
	Ports       []int         `json:"ports,omitempty"`
	DependsOn   []string      `json:"depends_on,omitempty"`
	Target      string        `json:"target,omitempty"`
	Note        string        `json:"note,omitempty"`
}

// ServiceShowResult is a service's contract, facts and live summary.
type ServiceShowResult struct {
	Info      ServiceInfo `json:"info"`
	Spec      ServiceSpec `json:"spec"`
	Plain     bool        `json:"plain"`
	Approvals []string    `json:"approvals"`
	// Artifact is what install would write now; Stale says it differs
	// from the installed one (re-run install to apply).
	ArtifactDigest string `json:"artifact_digest,omitempty"`
	Stale          bool   `json:"stale"`
}

// DriftItem is one difference between desired and actual state.
type DriftItem struct {
	Field    string `json:"field"`
	Expected string `json:"expected"`
	Actual   string `json:"actual"`
	Action   string `json:"action"` // start|stop|enable|disable|reinstall|investigate
	Risk     string `json:"risk"`   // low|medium|high
	Permit   string `json:"permit"` // auto|apply|report
	Blocked  string `json:"blocked,omitempty"`
}

// ServicePlan is the drift of one service.
type ServicePlan struct {
	Name   string      `json:"name"`
	Unit   string      `json:"unit"`
	Origin string      `json:"origin"`
	Policy string      `json:"policy"`
	Drift  []DriftItem `json:"drift"`
}

// PlanResult is a reconcile plan. ID is set (and the plan kept for apply
// until ExpiresAt) only for admins.
type PlanResult struct {
	ID         string        `json:"id,omitempty"`
	Digest     string        `json:"digest"`
	CreatedAt  int64         `json:"created_at"`
	ExpiresAt  int64         `json:"expires_at,omitempty"`
	Services   []ServicePlan `json:"services"`
	Drifted    int           `json:"drifted"`
	Executable int           `json:"executable"` // items an apply would run
}

// Redactor is implemented by the params of Sensitive operations.
type Redactor interface{ Redacted() any }

// SecretSetParams creates (secret.set) or rotates (secret.rotate) a
// secret. Value is base64 on the wire and never leaves the daemon.
type SecretSetParams struct {
	Name  string `json:"name"`
	Value []byte `json:"value"`
	Note  string `json:"note,omitempty"`
}

// Redacted is the form that is hashed into the audit log: the value is
// gone, so the hash cannot be used to guess a low-entropy secret.
func (p *SecretSetParams) Redacted() any {
	return SecretSetParams{Name: p.Name, Note: p.Note}
}

// SecretVersionInfo describes one stored version (no value).
type SecretVersionInfo struct {
	Version   int    `json:"version"`
	State     string `json:"state"`
	CreatedAt int64  `json:"created_at"`
}

// SecretInfo is a secret's metadata: never its value.
type SecretInfo struct {
	Name      string              `json:"name"`
	Ref       string              `json:"ref"`
	Current   int                 `json:"current"`
	Revision  int64               `json:"revision"`
	Note      string              `json:"note,omitempty"`
	CreatedBy string              `json:"created_by"`
	CreatedAt int64               `json:"created_at"`
	RotatedAt int64               `json:"rotated_at,omitempty"`
	Versions  []SecretVersionInfo `json:"versions"`
	Bindings  []string            `json:"bindings"` // service/credential
	KeyMode   string              `json:"key_mode"`
}

// SecretListResult lists secrets.
type SecretListResult struct {
	Secrets []SecretInfo `json:"secrets"`
}

// DriftStatus is the persisted drift of one service: unchanged since
// Since, last confirmed at CheckedAt.
type DriftStatus struct {
	Name      string      `json:"name"`
	Drift     []DriftItem `json:"drift"`
	Since     int64       `json:"since"`
	CheckedAt int64       `json:"checked_at"`
}

// ReconcileStatusResult is the drift state the convergence loop keeps.
type ReconcileStatusResult struct {
	Services []DriftStatus `json:"services"`
	Drifted  int           `json:"drifted"`
}

// Correction is what one apply did to one service.
type Correction struct {
	Service string   `json:"service"`
	OpID    string   `json:"op_id"`
	Actions []string `json:"actions"`
}

type ApplyResult struct {
	PlanID  string       `json:"plan_id"`
	Applied []Correction `json:"applied"`
	Message string       `json:"message"`
}

type UnitInfo struct {
	Name        string `json:"name"`
	Class       string `json:"class"` // managed|adopted|registered|external
	ActiveState string `json:"active_state"`
	SubState    string `json:"sub_state"`
	FileState   string `json:"unit_file_state"`
}

type ServiceListResult struct {
	Services []ServiceInfo `json:"services"`
	Units    []UnitInfo    `json:"units,omitempty"`
}

type StatusResult struct {
	Services []ServiceInfo `json:"services"`
	Drift    int           `json:"drift"`
	Ports    []int         `json:"listening_ports"`
}

type OpResult struct {
	OpID    string `json:"op_id"`
	Message string `json:"message"`
	Detail  any    `json:"detail,omitempty"`
}

type LogsResult struct {
	Lines []string `json:"lines"`
}

type UnitTextResult struct {
	Unit string `json:"unit"`
	Text string `json:"text"`
}

type Event struct {
	Seq     int64  `json:"seq"`
	TS      int64  `json:"ts"`
	Kind    string `json:"kind"`
	Subject string `json:"subject"`
	Data    string `json:"data"`
}

type UserInfo struct {
	Name     string    `json:"name"`
	UID      uint32    `json:"uid"`
	Kind     string    `json:"kind"`
	Managed  bool      `json:"managed"`
	Shell    string    `json:"shell"`
	Disabled bool      `json:"disabled"`
	Groups   []string  `json:"groups"`
	Keys     []KeyInfo `json:"keys,omitempty"`
}

type GroupInfo struct {
	Name    string   `json:"name"`
	GID     uint32   `json:"gid"`
	Managed bool     `json:"managed"`
	Members []string `json:"members"`
}

type KeyInfo struct {
	Fingerprint string `json:"fingerprint"`
	Type        string `json:"type"`
	Comment     string `json:"comment"`
	Name        string `json:"name"`
	Status      string `json:"status"` // active|disabled|revoked|external
	Live        bool   `json:"live"`
	Managed     bool   `json:"managed"`
}

type KeyGenerateResult struct {
	OpID        string `json:"op_id"`
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"public_key"`
	PrivatePath string `json:"private_key_path"`
}

type SshdResult struct {
	Settings map[string]string `json:"settings"`
	Managed  map[string]string `json:"managed"`
}

type AuditRecord struct {
	Seq      int64  `json:"seq"`
	TS       int64  `json:"ts"`
	UID      uint32 `json:"uid"`
	PID      int32  `json:"pid"`
	User     string `json:"user"`
	Op       string `json:"op"`
	Request  string `json:"request_sha256"`
	Decision string `json:"decision"`
	Rule     string `json:"rule"`
	Reason   string `json:"reason"`
	Outcome  string `json:"outcome"`
	Code     string `json:"code"`
	OpID     string `json:"op_id"`
	PrevHash string `json:"prev_hash"`
	Hash     string `json:"hash"`
}

type AuditVerifyResult struct {
	Records int64  `json:"records"`
	OK      bool   `json:"ok"`
	BadSeq  int64  `json:"bad_seq,omitempty"`
	Head    string `json:"head"`
	Message string `json:"message"`
}

type PolicyResult struct {
	AdminGroups []string     `json:"admin_groups"`
	AdminUsers  []string     `json:"admin_users"`
	Grants      []GroupGrant `json:"grants"`
}

type GroupGrant struct {
	ID        int64           `json:"id"`
	Group     string          `json:"group"`
	Ops       []string        `json:"ops"`
	Selector  ServiceSelector `json:"selector"`
	Note      string          `json:"note"`
	CreatedBy string          `json:"created_by"`
	CreatedAt int64           `json:"created_at"`
}

type PolicyGrantResult struct {
	ID int64 `json:"id"`
}

type PolicyDecision struct {
	Allow  bool   `json:"allow"`
	Rule   string `json:"rule"`
	Reason string `json:"reason"`
	Scope  string `json:"scope"`
}

type PolicyExplainResult struct {
	Subject  string         `json:"subject"`
	Op       string         `json:"op"`
	Resource string         `json:"resource"`
	Decision PolicyDecision `json:"decision"`
	Trace    []string       `json:"trace"`
}

// ---- monitor ----

// MonitorItemsParams filters monitor.items by category ("" = all).
type MonitorItemsParams struct {
	Category string `json:"category"` // registered|unregistered|system
}

// MonitorFindingsParams filters monitor.findings.
type MonitorFindingsParams struct {
	Open bool `json:"open"`
}

// MonitorCheckParams asks for a post-deploy health check.
type MonitorCheckParams struct {
	Name string `json:"name"`
	// WindowSeconds is the stability window (default 10, at most 120).
	WindowSeconds int `json:"window_seconds"`
}

// MonitorItem is one top-level entry under the root.
type MonitorItem struct {
	Path      string `json:"path"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Category  string `json:"category"`
	Service   string `json:"service,omitempty"`
	UID       uint32 `json:"uid"`
	GID       uint32 `json:"gid"`
	Mode      uint32 `json:"mode"`
	IsDir     bool   `json:"is_dir"`
	FirstSeen int64  `json:"first_seen"`
	LastSeen  int64  `json:"last_seen"`
}

// MonitorScanInfo describes one scan (times in unix milliseconds).
type MonitorScanInfo struct {
	Mode       string `json:"mode"`
	StartedAt  int64  `json:"started_at"`
	FinishedAt int64  `json:"finished_at"`
	Complete   bool   `json:"complete"`
	Entries    int    `json:"entries"`
	Findings   int    `json:"findings"`
	New        int    `json:"new"`
	Error      string `json:"error,omitempty"`
}

// MonitorItemsResult lists items in their columns.
type MonitorItemsResult struct {
	Registered   []MonitorItem    `json:"registered"`
	Unregistered []MonitorItem    `json:"unregistered"`
	System       []MonitorItem    `json:"system"`
	LastScan     *MonitorScanInfo `json:"last_scan,omitempty"`
}

// MonitorFinding is one finding (times in unix milliseconds).
type MonitorFinding struct {
	ID         int64  `json:"id"`
	Kind       string `json:"kind"`
	Subject    string `json:"subject"`
	Detail     string `json:"detail"`
	Severity   string `json:"severity"`
	Declared   bool   `json:"declared"`
	FirstSeen  int64  `json:"first_seen"`
	LastSeen   int64  `json:"last_seen"`
	ResolvedAt int64  `json:"resolved_at"`
}

// MonitorFindingsResult lists findings.
type MonitorFindingsResult struct {
	Findings []MonitorFinding `json:"findings"`
}

// MonitorCheckItem is one line of a health check.
type MonitorCheckItem struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// MonitorCheckResult is a post-deploy health check.
type MonitorCheckResult struct {
	Service string             `json:"service"`
	Status  string             `json:"status"` // pass|warn|fail
	Checks  []MonitorCheckItem `json:"checks"`
}

// ---- notify ----

// NotifyListParams filters the caller's notifications.
type NotifyListParams struct {
	UnreadOnly bool   `json:"unread_only"`
	Topic      string `json:"topic"`
	Severity   string `json:"severity"`
	BeforeID   int64  `json:"before_id"`
	Limit      int    `json:"limit"` // default 50, at most 200
}

// NotifyIDsParams names notifications.
type NotifyIDsParams struct {
	IDs []int64 `json:"ids"`
}

// NotificationInfo is a notification as the caller sees it.
type NotificationInfo struct {
	ID        int64  `json:"id"`
	Topic     string `json:"topic"`
	Severity  string `json:"severity"`
	Subject   string `json:"subject"`
	Title     string `json:"title"`
	Body      string `json:"body"`
	Audience  string `json:"audience"` // admins | user:NAME | group:NAME
	Count     int    `json:"count"`
	CreatedAt int64  `json:"created_at"`
	LastAt    int64  `json:"last_at"`
	Read      bool   `json:"read"`
	ReadAt    int64  `json:"read_at"`
}

// NotifyListResult is a page of notifications, newest first.
type NotifyListResult struct {
	Notifications []NotificationInfo `json:"notifications"`
}

// NotifyCountResult counts the caller's notifications.
type NotifyCountResult struct {
	Total  int64 `json:"total"`
	Unread int64 `json:"unread"`
}

// NotifyMarkResult is how many read marks changed.
type NotifyMarkResult struct {
	Changed int64 `json:"changed"`
}
