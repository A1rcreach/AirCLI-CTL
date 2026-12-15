package api

// Op names one API operation.
type Op string

const (
	OpIdentityWhoami Op = "identity.whoami"
	OpSystemHealth   Op = "system.health"
	OpSystemStatus   Op = "system.status"
	OpSystemEvents   Op = "system.events"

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
	OpServiceBuiltinList    Op = "service.builtin.list"
	OpServiceUnit           Op = "service.unit"
	OpServiceBackup         Op = "service.backup"
	OpServiceAdopt          Op = "service.adopt"
	OpServiceRegister       Op = "service.register"
	OpServiceRunAsApprove   Op = "service.run_as.approve"
	OpServiceRunAsRevoke    Op = "service.run_as.revoke"
	OpServiceSandboxApprove Op = "service.sandbox.approve"
	OpServiceSandboxRevoke  Op = "service.sandbox.revoke"
	OpServiceSetDesired     Op = "service.set_desired"

	OpReconcilePlan  Op = "reconcile.plan"
	OpReconcileApply Op = "reconcile.apply"
	// OpReconcileCorrect applies the automatic corrections of one service
	// (the reconciler's own request, principal system:reconcile).
	OpReconcileCorrect Op = "reconcile.correct"
	// OpServiceRedeliver re-delivers a rotated secret to one service (the
	// rotation's own request, principal system:secret-rotation).
	OpServiceRedeliver Op = "service.redeliver"
	OpSecretSet        Op = "secret.set"
	OpSecretRotate     Op = "secret.rotate"
	OpSecretList       Op = "secret.list"
	OpSecretShow       Op = "secret.show"
	OpSecretDelete     Op = "secret.delete"
	OpSecretPrune      Op = "secret.prune"
	// OpReconcileStatus reads the persisted drift of the last pass.
	OpReconcileStatus Op = "reconcile.status"

	OpNotifyList    Op = "notify.list"
	OpNotifyCount   Op = "notify.count"
	OpNotifyRead    Op = "notify.read"
	OpNotifyUnread  Op = "notify.unread"
	OpNotifyReadAll Op = "notify.read_all"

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
	OpUserSudoGrant  Op = "user.sudo.grant"
	OpUserSudoRevoke Op = "user.sudo.revoke"

	OpGroupCreate       Op = "group.create"
	OpGroupDelete       Op = "group.delete"
	OpGroupAddMember    Op = "group.add_member"
	OpGroupRemoveMember Op = "group.remove_member"
	OpGroupList         Op = "group.list"

	OpSSHKeyList     Op = "sshkey.list"
	OpSSHKeyAdd      Op = "sshkey.add"
	OpSSHKeyDisable  Op = "sshkey.disable"
	OpSSHKeyEnable   Op = "sshkey.enable"
	OpSSHKeyRevoke   Op = "sshkey.revoke"
	OpSSHKeyRotate   Op = "sshkey.rotate"
	OpSSHKeyGenerate Op = "sshkey.generate"
	OpSSHKeyCleanup  Op = "sshkey.cleanup"

	OpSshdShow Op = "sshd.show"
	OpSshdSet  Op = "sshd.set"
	// OpStateSshd reads the machine's sshd state for the CTL service (link-only).
	OpStateSshd Op = "state.sshd"
	// OpStateOwned reads the daemon's owned ledger and its drift for the
	// CTL service (link-only).
	OpStateOwned Op = "state.owned"
	// OpStateService reads what the machine reports for the services on
	// it, with the host's listeners and containers (link-only; machine
	// facts only, no desired state).
	OpStateService Op = "state.service"
	// OpStateUnits reads the state of units by name, registered to a
	// service or not (built-in services; a unit name before a create)
	// (link-only).
	OpStateUnits Op = "state.units"
	// OpStateLogs reads the last journal lines of a unit (link-only).
	OpStateLogs Op = "state.logs"
	// OpStateHost reads the machine layout the CTL service renders for:
	// the managed root, the ops identity and the credential launcher
	// (link-only).
	OpStateHost Op = "state.host"
	// OpStateAccounts reads the host's users and groups (passwd and group;
	// link-only): the CTL service checks and lists accounts from it.
	OpStateAccounts Op = "state.accounts"
	// OpStateAuthKeys reads a user's authorized_keys entries and the key
	// pairs generated for the user (link-only).
	OpStateAuthKeys Op = "state.authkeys"
	// OpEventsFetch reads the daemon's outbox after the CTL service's
	// cursor, waiting up to wait_ms for a first event (link-only).
	OpEventsFetch Op = "events.fetch"
	// OpEventsAck tells the daemon the CTL service saved the events
	// through a sequence; the daemon drops them (link-only).
	OpEventsAck Op = "events.ack"

	OpAptInstall Op = "apt.install"

	// audit.exec.* is the daemon's execution audit: what the daemon ran.
	OpAuditExecList   Op = "audit.exec.list"
	OpAuditExecVerify Op = "audit.exec.verify"
	OpAuditExecFlush  Op = "audit.exec.flush"
	// audit.authz.* is the authorization audit: the CTL service's chain of
	// decisions (intent) and their results.
	OpAuditAuthzList   Op = "audit.authz.list"
	OpAuditAuthzVerify Op = "audit.authz.verify"

	OpPolicyShow         Op = "policy.show"
	OpPolicyRoleCreate   Op = "policy.role.create"
	OpPolicyRoleDelete   Op = "policy.role.delete"
	OpPolicyRoleShow     Op = "policy.role.show"
	OpPolicyRoleHistory  Op = "policy.role.history"
	OpPolicyRoleEdit     Op = "policy.role.edit"
	OpPolicyRoleReset    Op = "policy.role.reset"
	OpPolicyRoleRollback Op = "policy.role.rollback"
	OpPolicyExplain      Op = "policy.explain"
)

// Spec describes an operation on the wire: its params type and framing.
// Its policy class and effect are declared by the owning module's
// operation table (app/module.OpDef).
type Spec struct {
	New    func() any // returns a pointer to a zero params value
	Stream bool       // may send several responses
	// Sensitive params carry a secret value: they implement Redactor and
	// only their redacted form is ever hashed, logged or journaled.
	Sensitive bool
	// Confirm is the web confirmation tier of a daemon operation, which
	// the CTL service forwards and enforces (the CTL service's own
	// operations declare theirs in their definitions).
	Confirm Confirm
}

func p[T any]() func() any { return func() any { return new(T) } }

// Ops is the complete operation table. Anything not listed is rejected.
var Ops = map[Op]Spec{
	OpIdentityWhoami:            {New: p[Empty]()},
	OpIdentityLogin:             {New: p[LoginParams](), Sensitive: true},
	OpIdentityTOTPBegin:         {New: p[Empty]()},
	OpIdentityTOTPConfirm:       {New: p[TOTPCodeParams](), Sensitive: true},
	OpIdentityTOTPDisable:       {New: p[TOTPDisableParams](), Sensitive: true},
	OpIdentityLogout:            {New: p[LogoutParams](), Sensitive: true},
	OpIdentityPasswd:            {New: p[PasswdParams](), Sensitive: true},
	OpIdentityAccountList:       {New: p[Empty]()},
	OpIdentityAccountCreate:     {New: p[AccountCreateParams]()},
	OpIdentityAccountDelete:     {New: p[NameParams]()},
	OpIdentityAccountDisable:    {New: p[NameParams]()},
	OpIdentityAccountEnable:     {New: p[NameParams]()},
	OpIdentityAccountRoleAdd:    {New: p[AccountRoleParams]()},
	OpIdentityAccountRoleRemove: {New: p[AccountRoleParams]()},
	OpIdentityAccountBind:       {New: p[AccountBindParams]()},
	OpIdentityAccountUnbind:     {New: p[NameParams]()},
	OpIdentityOIDCDiscovery:     {New: p[Empty]()},
	OpIdentityOIDCJWKS:          {New: p[Empty]()},
	OpIdentityOIDCAuthorize:     {New: p[OIDCAuthorizeParams]()},
	OpIdentityOIDCToken:         {New: p[OIDCTokenParams](), Sensitive: true},
	OpIdentityOIDCClientList:    {New: p[Empty]()},
	OpIdentityOIDCClientCreate:  {New: p[OIDCClientCreateParams]()},
	OpIdentityOIDCClientDelete:  {New: p[NameParams]()},
	OpIdentityOIDCKeyList:       {New: p[OIDCKeyListParams]()},
	OpIdentityOIDCKeyRotate:     {New: p[OIDCKeyRotateParams]()},
	OpSystemHealth:              {New: p[Empty]()},
	OpSystemStatus:              {New: p[Empty]()},
	OpSystemEvents:              {New: p[EventsParams](), Stream: true},

	OpServiceCreate:         {New: p[ServiceCreateParams]()},
	OpServiceUpdate:         {New: p[ServiceUpdateParams]()},
	OpServiceEnable:         {New: p[NameParams]()},
	OpServiceShow:           {New: p[NameParams]()},
	OpServiceDelete:         {New: p[NameParams]()},
	OpServiceInstall:        {New: p[NameParams]()},
	OpServiceStart:          {New: p[NameParams]()},
	OpServiceStop:           {New: p[NameParams]()},
	OpServiceRestart:        {New: p[NameParams]()},
	OpServiceDisable:        {New: p[NameParams]()},
	OpServiceUninstall:      {New: p[ServiceUninstallParams]()},
	OpServiceList:           {New: p[ServiceListParams]()},
	OpServiceStatus:         {New: p[NameParams]()},
	OpServiceLogs:           {New: p[ServiceLogsParams]()},
	OpServiceBuiltinList:    {New: p[Empty]()},
	OpServiceUnit:           {New: p[NameParams]()},
	OpServiceBackup:         {New: p[NameParams]()},
	OpServiceAdopt:          {New: p[ServiceAdoptParams]()},
	OpServiceRegister:       {New: p[ServiceRegisterParams]()},
	OpServiceRunAsApprove:   {New: p[ApproveRunAsParams]()},
	OpServiceRunAsRevoke:    {New: p[NameParams]()},
	OpServiceSandboxApprove: {New: p[ApproveSandboxParams]()},
	OpServiceSandboxRevoke:  {New: p[NameParams]()},
	OpServiceSetDesired:     {New: p[ServiceSetDesiredParams]()},

	OpSecretSet:    {New: p[SecretSetParams](), Sensitive: true},
	OpSecretRotate: {New: p[SecretSetParams](), Sensitive: true},
	OpSecretList:   {New: p[Empty]()},
	OpSecretShow:   {New: p[NameParams]()},
	OpSecretDelete: {New: p[NameParams]()},
	OpSecretPrune:  {New: p[NameParams]()},

	OpReconcilePlan:    {New: p[ReconcilePlanParams]()},
	OpReconcileApply:   {New: p[ReconcileApplyParams]()},
	OpReconcileCorrect: {New: p[ReconcileCorrectParams]()},
	OpServiceRedeliver: {New: p[ServiceRedeliverParams]()},
	OpReconcileStatus:  {New: p[ReconcilePlanParams]()},

	OpNotifyList:    {New: p[NotifyListParams]()},
	OpNotifyCount:   {New: p[Empty]()},
	OpNotifyRead:    {New: p[NotifyIDsParams]()},
	OpNotifyUnread:  {New: p[NotifyIDsParams]()},
	OpNotifyReadAll: {New: p[Empty]()},

	OpMonitorItems:    {New: p[MonitorItemsParams]()},
	OpMonitorFindings: {New: p[MonitorFindingsParams]()},
	OpMonitorScan:     {New: p[Empty](), Confirm: ConfirmClick},
	OpMonitorCheck:    {New: p[MonitorCheckParams]()},

	OpUserCreate:     {New: p[UserCreateParams]()},
	OpUserDelete:     {New: p[NameParams]()},
	OpUserDisable:    {New: p[NameParams]()},
	OpUserEnable:     {New: p[NameParams]()},
	OpUserList:       {New: p[UserListParams]()},
	OpUserShow:       {New: p[NameParams]()},
	OpUserSudoGrant:  {New: p[NameParams]()},
	OpUserSudoRevoke: {New: p[NameParams]()},

	OpGroupCreate:       {New: p[NameParams]()},
	OpGroupDelete:       {New: p[NameParams]()},
	OpGroupAddMember:    {New: p[GroupMemberParams]()},
	OpGroupRemoveMember: {New: p[GroupMemberParams]()},
	OpGroupList:         {New: p[Empty]()},

	OpSSHKeyList:     {New: p[SSHKeyListParams]()},
	OpSSHKeyAdd:      {New: p[SSHKeyAddParams]()},
	OpSSHKeyDisable:  {New: p[SSHKeyRefParams]()},
	OpSSHKeyEnable:   {New: p[SSHKeyRefParams]()},
	OpSSHKeyRevoke:   {New: p[SSHKeyRefParams]()},
	OpSSHKeyRotate:   {New: p[SSHKeyRotateParams]()},
	OpSSHKeyGenerate: {New: p[SSHKeyGenerateParams]()},
	OpSSHKeyCleanup:  {New: p[UserParams]()},

	OpSshdShow:      {New: p[Empty]()},
	OpSshdSet:       {New: p[SshdSetParams]()},
	OpStateSshd:     {New: p[Empty]()},
	OpStateOwned:    {New: p[Empty]()},
	OpStateService:  {New: p[StateServiceParams]()},
	OpStateUnits:    {New: p[StateUnitsParams]()},
	OpStateLogs:     {New: p[StateLogsParams]()},
	OpStateHost:     {New: p[Empty]()},
	OpStateAccounts: {New: p[Empty]()},
	OpStateAuthKeys: {New: p[UserParams]()},
	OpEventsFetch:   {New: p[EventsFetchParams]()},
	OpEventsAck:     {New: p[EventsAckParams]()},

	OpGatewaySiteList:   {New: p[Empty]()},
	OpGatewaySiteSet:    {New: p[GatewaySiteSetParams]()},
	OpGatewaySiteDelete: {New: p[NameParams]()},
	OpGatewayApply:      {New: p[Empty]()},
	OpGatewayStatus:     {New: p[Empty]()},

	OpSystemCTLRestart:      {New: p[Empty](), Confirm: ConfirmHold},
	OpSystemCTLRekey:        {New: p[Empty](), Confirm: ConfirmHold},
	OpSystemCTLRekeyPromote: {New: p[Empty]()},
	OpSystemConfigShow:      {New: p[Empty]()},
	OpSettingCatalog:        {New: p[SettingCatalogParams]()},
	OpSettingShow:           {New: p[Empty]()},
	OpSettingSet:            {New: p[SettingSetParams]()},
	OpSettingReset:          {New: p[SettingResetParams]()},
	OpSettingSystemShow:     {New: p[Empty]()},
	OpSettingSystemSet:      {New: p[SettingSetParams]()},
	OpSettingPolicySet:      {New: p[SettingPolicySetParams]()},
	OpSettingPolicyClear:    {New: p[SettingKeyParams]()},
	OpSystemDaemonSettings:  {New: p[Empty]()},
	OpSystemLinkCerts:       {New: p[Empty]()},
	OpSystemCertKeygen:      {New: p[CertKeygenParams]()},
	OpSystemCertPlace:       {New: p[CertPlaceParams]()},
	OpSystemCertPrune:       {New: p[CertPruneParams]()},
	OpSystemRemoteVerify:    {New: p[RemoteVerifyParams]()},

	OpCertLinkList:     {New: p[Empty]()},
	OpCertLinkRevoke:   {New: p[CertLinkRevokeParams]()},
	OpCertRemoteList:   {New: p[Empty]()},
	OpCertRemoteIssue:  {New: p[CertRemoteIssueParams]()},
	OpCertRemoteRevoke: {New: p[CertRemoteRevokeParams]()},
	OpCertImport:       {New: p[CertImportParams](), Sensitive: true},
	OpCertList:         {New: p[Empty]()},
	OpCertShow:         {New: p[NameParams]()},
	OpCertDelete:       {New: p[NameParams]()},
	OpCertRenew:        {New: p[NameParams]()},
	OpCertACME:         {New: p[CertACMEParams]()},

	OpAptInstall:     {New: p[AptInstallParams](), Confirm: ConfirmClick},
	OpPlanQuery:      {New: p[PlanQueryParams]()},
	OpPlanApply:      {New: p[Plan](), Sensitive: true},
	OpAccessDescribe: {New: p[DescribeParams]()},
	OpAccessClasses:  {New: p[Empty]()},

	OpAuditExecList:   {New: p[AuditExecListParams]()},
	OpAuditExecVerify: {New: p[Empty]()},
	OpAuditExecFlush:  {New: p[Empty]()},

	OpPolicyShow:           {New: p[Empty]()},
	OpPolicyRoleCreate:     {New: p[PolicyRoleParams]()},
	OpPolicyRoleDelete:     {New: p[NameParams]()},
	OpPolicyRoleShow:       {New: p[NameParams]()},
	OpPolicyRoleHistory:    {New: p[NameParams]()},
	OpPolicyRoleEdit:       {New: p[PolicyRoleEditParams]()},
	OpPolicyRoleReset:      {New: p[PolicyRoleResetParams]()},
	OpPolicyRoleRollback:   {New: p[PolicyRoleRollbackParams]()},
	OpPolicyExplain:        {New: p[PolicyExplainParams]()},
	OpPolicyFactoryShow:    {New: p[Empty]()},
	OpPolicyFactoryDismiss: {New: p[PolicyFactoryDismissParams]()},
	OpAuditAuthzList:       {New: p[AuditAuthzListParams]()},
	OpAuditAuthzVerify:     {New: p[Empty]()},
}

// ---- params ----

type Empty struct{}

type NameParams struct {
	Name string `json:"name"`
}

// ServiceUninstallParams: Restart is the operator's choice for an adopted
// unit, required for one (true: restart it with its vendor settings when
// it runs; false: leave the running process, which keeps airctl's
// settings until its next restart). A managed unit is stopped, so true is
// refused for one.
type ServiceUninstallParams struct {
	Name    string `json:"name"`
	Restart *bool  `json:"restart,omitempty"`
}

type UserParams struct {
	User string `json:"user"`
}

// EventsFetchParams: events after Since (at most Limit, default 500);
// WaitMs > 0 waits up to that long (at most 25 s) for a first event.
type EventsFetchParams struct {
	Since  int64 `json:"since"`
	Limit  int   `json:"limit"`
	WaitMs int   `json:"wait_ms"`
}

// EventsAckParams: the events through Through are saved by the CTL service.
type EventsAckParams struct {
	Through int64 `json:"through"`
}

// EventsParams selects events of the merged stream. Without Follow the
// answer is the newest Limit events with Since < seq < Before (Before 0:
// no upper bound), oldest first, like tail: to page back, send the first
// seq of the page as Before. With Follow, like journalctl -f, the stream
// first sends the newest Limit events after Since (0: none), then every
// later event, and never ends; Before does not apply.
type EventsParams struct {
	Since  int64 `json:"since"`
	Before int64 `json:"before"`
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
	DependsOn   []string            `json:"depends_on"` // a note: stored and shown, never enforced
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

// ReconcileCorrectParams names the service and the corrections the pass
// chose (they must still be what the auto policy permits).
type ReconcileCorrectParams struct {
	Service string   `json:"service"`
	Actions []string `json:"actions"`
}

// ServiceRedeliverParams names the queued re-delivery.
type ServiceRedeliverParams struct {
	Service string `json:"service"`
	Secret  string `json:"secret"`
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

type SSHKeyListParams struct {
	User string `json:"user"`
}

type SSHKeyAddParams struct {
	User      string `json:"user"`
	PublicKey string `json:"public_key"`
	Name      string `json:"name"`
}

type SSHKeyRefParams struct {
	User        string `json:"user"`
	Fingerprint string `json:"fingerprint"`
}

type SSHKeyRotateParams struct {
	User           string `json:"user"`
	OldFingerprint string `json:"old_fingerprint"`
	PublicKey      string `json:"public_key"`
}

type SSHKeyGenerateParams struct {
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

// AuditAuthzListParams asks for the newest authorization audit records.
type AuditAuthzListParams struct {
	Limit int `json:"limit"`
}

// DecisionRecord is one record of the authorization audit: an intent
// (who asked for what on which channel, the decision and its rule) or
// the result that follows it (outcome, code and, for a change the
// daemon executed through plan.apply, the seq of its exec_log entry).
type DecisionRecord struct {
	Seq           int64    `json:"seq"`
	TS            int64    `json:"ts"`
	Phase         string   `json:"phase"`
	RequestID     string   `json:"request_id"`
	User          string   `json:"user"`
	Via           string   `json:"via"`
	Op            string   `json:"op"`
	Request       string   `json:"request_sha256"`
	Decision      string   `json:"decision"`
	Rule          string   `json:"rule"`
	Reason        string   `json:"reason"`
	ReasonCode    string   `json:"reason_code"`
	Roles         []string `json:"roles"`
	AuthzRevision int64    `json:"authz_revision"`
	Outcome       string   `json:"outcome"`
	Code          string   `json:"code"`
	ExecSeq       int64    `json:"exec_seq"`
	PrevHash      string   `json:"prev_hash"`
	Hash          string   `json:"hash"`
}

type AuditExecListParams struct {
	Limit int `json:"limit"`
}

// PolicyRoleParams creates a custom role; its rules are version 1.
type PolicyRoleParams struct {
	Name  string     `json:"name"`
	Note  string     `json:"note"`
	Rules []RoleRule `json:"rules"`
}

// ServiceSelector narrows a rule to services (empty: every service).
type ServiceSelector struct {
	Names     []string `json:"names"`
	Kinds     []string `json:"kinds"`
	PlainOnly bool     `json:"plain_only"`
}

// RoleRule permits operations: public reads (no selector) and service
// operations on the services the selector covers.
type RoleRule struct {
	Ops      []string        `json:"ops"`
	Selector ServiceSelector `json:"selector"`
}

// PolicyRoleEditParams replaces a role's rules with a new version, when
// the version in effect is still ExpectVersion.
type PolicyRoleEditParams struct {
	Name          string     `json:"name"`
	ExpectVersion int64      `json:"expect_version"`
	Rules         []RoleRule `json:"rules"`
	DryRun        bool       `json:"dry_run,omitempty"`
}

// DryRunner is the params of a write that can be previewed: with
// dry_run it computes its change, writes nothing and is audited with
// outcome dry-run.
type DryRunner interface{ Dry() bool }

func (p *PolicyRoleEditParams) Dry() bool     { return p.DryRun }
func (p *PolicyRoleResetParams) Dry() bool    { return p.DryRun }
func (p *PolicyRoleRollbackParams) Dry() bool { return p.DryRun }
func (p *AccountRoleParams) Dry() bool        { return p.DryRun }

// PolicyRoleResetParams publishes the factory template of the built-in
// role user as its new version.
type PolicyRoleResetParams struct {
	Name          string `json:"name"`
	ExpectVersion int64  `json:"expect_version"`
	DryRun        bool   `json:"dry_run,omitempty"`
}

// PolicyRoleRollbackParams publishes a copy of version To as the role's
// new version.
type PolicyRoleRollbackParams struct {
	Name          string `json:"name"`
	To            int64  `json:"to"`
	ExpectVersion int64  `json:"expect_version"`
	DryRun        bool   `json:"dry_run,omitempty"`
}

// PolicyExplainParams asks how policy decides op for a subject (another
// account, admin only; empty = the caller) on a resource (a service,
// user or key owner name, depending on the op).
type PolicyExplainParams struct {
	Subject  string `json:"subject"`
	Op       string `json:"op"`
	Resource string `json:"resource"`
}

// ---- results ----

type WhoamiResult struct {
	UID    uint32   `json:"uid"`
	User   string   `json:"user"` // account name (root, ctl-service)
	Roles  []string `json:"roles"`
	Host   string   `json:"host,omitempty"` // bound host account
	Unread int64    `json:"unread"`         // unread notifications
	// Delegate is the account that acted for User ("" = direct); Via is
	// the channel the request named.
	Delegate string `json:"delegate,omitempty"`
	Via      string `json:"via,omitempty"`
}

type HealthResult struct {
	Operations   int64  `json:"operations"`
	Failed       int64  `json:"failed"`
	Unfinished   int64  `json:"unfinished"`
	AuditRecords int64  `json:"audit_records"`
	AuditChain   string `json:"audit_chain"`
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
	// Expected is what the installed record renders to on this machine,
	// as the CTL reconciler compares it with state.service.
	Expected ServiceExpected `json:"expected"`
}

// ServiceExpected: the digest of the installed artifact (InstalledDigest,
// "" = not installed), the ExecStart an installed managed or adopted
// service runs, and its run identity resolved to ids (-1 = missing).
type ServiceExpected struct {
	InstalledDigest string   `json:"installed_digest,omitempty"`
	ExecStart       []string `json:"exec_start,omitempty"`
	UID             int64    `json:"uid"`
	GID             int64    `json:"gid"`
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
	Seq int64 `json:"seq"`
	TS  int64 `json:"ts"`
	// Source is where the event came from in the CTL service's merged
	// stream: "daemon" (machine events) or "ctl" (business events).
	Source  string `json:"source,omitempty"`
	Kind    string `json:"kind"`
	Subject string `json:"subject"`
	Data    string `json:"data"`
}

type UserInfo struct {
	Name     string       `json:"name"`
	UID      uint32       `json:"uid"`
	Kind     string       `json:"kind"`
	Managed  bool         `json:"managed"`
	Shell    string       `json:"shell"`
	Disabled bool         `json:"disabled"`
	Groups   []string     `json:"groups"`
	Keys     []SSHKeyInfo `json:"keys,omitempty"`
}

type GroupInfo struct {
	Name    string   `json:"name"`
	GID     uint32   `json:"gid"`
	Managed bool     `json:"managed"`
	Members []string `json:"members"`
}

type SSHKeyInfo struct {
	Fingerprint string `json:"fingerprint"`
	Type        string `json:"type"`
	Comment     string `json:"comment"`
	Name        string `json:"name"`
	Status      string `json:"status"` // active|disabled|revoked|external
	Live        bool   `json:"live"`
	Managed     bool   `json:"managed"`
}

type SSHKeyGenerateResult struct {
	OpID        string `json:"op_id"`
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"public_key"`
	PrivatePath string `json:"private_key_path"`
}

// StateServiceParams: the services to observe (none = every service on
// the machine).
type StateServiceParams struct {
	Names []string `json:"names,omitempty"`
	// Artifacts adds the text of airctl's artifact (the drop-in) to each
	// observation.
	Artifacts bool `json:"artifacts,omitempty"`
}

// StateUnitsParams names the units to read.
type StateUnitsParams struct {
	Units []string `json:"units,omitempty"`
	// All lists every .service unit systemd knows instead.
	All bool `json:"all,omitempty"`
}

// StateUnitsResult is the state of each unit asked for, in order.
type StateUnitsResult struct {
	Units []UnitFact `json:"units"`
}

// UnitFact is what systemd reports of one unit; Present is false when
// systemd does not know it.
type UnitFact struct {
	Unit          string `json:"unit"`
	Present       bool   `json:"present"`
	LoadState     string `json:"load_state,omitempty"`
	ActiveState   string `json:"active_state,omitempty"`
	SubState      string `json:"sub_state,omitempty"`
	UnitFileState string `json:"unit_file_state,omitempty"`
	MainPID       uint32 `json:"main_pid,omitempty"`
}

// StateLogsParams names the unit and how many journal lines to read.
type StateLogsParams struct {
	Unit  string `json:"unit"`
	Lines int    `json:"lines"`
}

// StateLogsResult is the unit's last journal lines.
type StateLogsResult struct {
	Lines []string `json:"lines"`
}

// StateHostResult is the machine layout: the managed root services live
// under, the ops identity plain services run as and the launcher units
// run for env:/arg: credential delivery.
type StateHostResult struct {
	Root     string `json:"root"`
	OpsUser  string `json:"ops_user"`
	OpsGroup string `json:"ops_group"`
	CredExec string `json:"cred_exec"`
	// Backups is the directory archives are published under
	// (<backups>/<service>/<archive>).
	Backups string `json:"backups"`
	// State is the daemon's state directory (secret files lie under it,
	// secretref.VersionPath).
	State string `json:"state"`
	// KeyMode is the key secret files are encrypted with ("host").
	KeyMode string `json:"key_mode"`
	// Units are the units of airctl's own services the daemon is
	// configured with, by name ("ctl"); a missing name is not configured.
	Units map[string]string `json:"units"`
	// PlacementRoot is the directory system.cert.place writes under (""
	// when placement is not configured).
	PlacementRoot string `json:"placement_root,omitempty"`
}

// StateServiceResult is what the machine reports: per service, and the
// host's listening sockets and running containers. Machine facts only.
type StateServiceResult struct {
	Services   []ServiceObservation `json:"services"`
	Listeners  []ListenerFact       `json:"listeners"`
	Containers map[string]bool      `json:"containers"`
}

// ServiceObservation: the unit's state, its configured identity and
// ExecStart (as systemd reports them), the main process and its identity,
// the unit's drop-ins and the digest of airctl's artifact on disk.
type ServiceObservation struct {
	Name           string   `json:"name"`
	Backend        string   `json:"backend"`
	Unit           string   `json:"unit,omitempty"`
	Present        bool     `json:"present"`
	LoadState      string   `json:"load_state,omitempty"`
	ActiveState    string   `json:"active_state,omitempty"`
	SubState       string   `json:"sub_state,omitempty"`
	UnitFileState  string   `json:"unit_file_state,omitempty"`
	ArtifactDigest string   `json:"artifact_digest,omitempty"`
	DropIns        []string `json:"drop_ins,omitempty"`
	ExecStart      []string `json:"exec_start,omitempty"`
	User           string   `json:"user,omitempty"`
	Group          string   `json:"group,omitempty"`
	// RunUID/RunGID resolve the registered run identity on this host (-1
	// when it does not resolve).
	RunUID    int64        `json:"run_uid"`
	RunGID    int64        `json:"run_gid"`
	MainPID   uint32       `json:"main_pid,omitempty"`
	NRestarts uint32       `json:"n_restarts,omitempty"`
	Process   *ProcessFact `json:"process,omitempty"`
	// Artifact is the text of airctl's artifact (when asked for).
	Artifact string `json:"artifact,omitempty"`
	Error    string `json:"error,omitempty"`
}

type ProcessFact struct {
	PID  uint32 `json:"pid"`
	UID  uint32 `json:"uid"`
	GID  uint32 `json:"gid"`
	Unit string `json:"unit,omitempty"`
}

// ListenerFact is a listening TCP socket and the process holding it.
type ListenerFact struct {
	Port int    `json:"port"`
	PID  uint32 `json:"pid,omitempty"`
	UID  uint32 `json:"uid"`
	Unit string `json:"unit,omitempty"`
}

// OwnedResult is the daemon's owned ledger: every machine object it
// wrote, the digest it wrote and the drift found since ("" = in sync,
// modified, missing; since: unix seconds first found).
type OwnedResult struct {
	Items []OwnedItem `json:"items"`
}

type OwnedItem struct {
	Kind    string `json:"kind"`
	Path    string `json:"path"`
	Service string `json:"service,omitempty"`
	Digest  string `json:"digest"`
	Drift   string `json:"drift,omitempty"`
	Since   int64  `json:"since,omitempty"`
}

type SshdResult struct {
	Settings map[string]string `json:"settings"`
	Managed  map[string]string `json:"managed"`
}

type AuditRecord struct {
	Seq       int64  `json:"seq"`
	TS        int64  `json:"ts"`
	UID       uint32 `json:"uid"`
	PID       int32  `json:"pid"`
	User      string `json:"user"`
	Op        string `json:"op"`
	Request   string `json:"request_sha256"`
	Decision  string `json:"decision"`
	Rule      string `json:"rule"`
	Reason    string `json:"reason"`
	Outcome   string `json:"outcome"`
	Code      string `json:"code"`
	OpID      string `json:"op_id"`
	RequestID string `json:"request_id"`
	Phase     string `json:"phase"`
	PrevHash  string `json:"prev_hash"`
	Hash      string `json:"hash"`
}

type AuditVerifyResult struct {
	Records int64  `json:"records"`
	OK      bool   `json:"ok"`
	BadSeq  int64  `json:"bad_seq,omitempty"`
	Head    string `json:"head"`
	Message string `json:"message"`
}

type PolicyResult struct {
	Roles []Role `json:"roles"`
}

// Role is a built-in or custom role; Version is the version in effect
// (0: admin, which has none).
type Role struct {
	Name      string `json:"name"`
	Builtin   bool   `json:"builtin"`
	Note      string `json:"note"`
	Version   int64  `json:"version"`
	CreatedBy string `json:"created_by"`
	CreatedAt int64  `json:"created_at"`
}

// RoleVersion is one immutable version of a role's rules.
type RoleVersion struct {
	Role          string     `json:"role"`
	Version       int64      `json:"version"`
	Rules         []RoleRule `json:"rules"`
	Digest        string     `json:"digest"`
	Source        string     `json:"source"` // factory|edit|reset|rollback
	FactoryDigest string     `json:"factory_digest"`
	CreatedBy     string     `json:"created_by"`
	CreatedAt     int64      `json:"created_at"`
}

// PolicyRoleResult is a role and its version in effect (none for admin).
type PolicyRoleResult struct {
	Role    Role         `json:"role"`
	Current *RoleVersion `json:"current"`
}

// PolicyRoleHistoryResult lists a role's versions, oldest first.
type PolicyRoleHistoryResult struct {
	Versions []RoleVersion `json:"versions"`
}

// PolicyRoleVersionResult is the version a create, edit, reset or
// rollback published.
type PolicyRoleVersionResult struct {
	Role    string     `json:"role"`
	Version int64      `json:"version"`
	Digest  string     `json:"digest"`
	DryRun  bool       `json:"dry_run,omitempty"`
	Change  RoleChange `json:"change"`
}

// RoleChange is what a role version or an assignment changes (or, with
// dry_run, would change): the operations, each under its selector, that
// appear and disappear, whether admin is given or taken, and how many
// accounts it touches.
type RoleChange struct {
	Added    []RoleRule `json:"added"`
	Removed  []RoleRule `json:"removed"`
	Admin    bool       `json:"admin,omitempty"`
	Accounts int64      `json:"accounts"`
}

// AccountRoleResult answers identity.account.role.add/remove.
type AccountRoleResult struct {
	Account string     `json:"account"`
	Role    string     `json:"role"`
	DryRun  bool       `json:"dry_run,omitempty"`
	Change  RoleChange `json:"change"`
}

type PolicyDecision struct {
	Allow  bool   `json:"allow"`
	Rule   string `json:"rule"`
	Reason string `json:"reason"`
	// ReasonCode is the reason as a fixed word: entry, self, admin,
	// owner, role (allowed); unknown-op, class-link-only, no-account,
	// not-owner, no-role, not-listed, class-admin-only, no-service-facts,
	// selector-mismatch, no-rule, account-disabled, account-gone,
	// unreadable (denied).
	ReasonCode string `json:"reason_code"`
	Scope      string `json:"scope"`
	// Roles are the role versions held (role:<name>`<version>) and
	// AuthzRevision the authorization revision the decision was made on.
	Roles         []string `json:"roles"`
	AuthzRevision int64    `json:"authz_revision"`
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

// StateAccountsResult is the reply to state.accounts: every local user
// and group, sorted by name.
type StateAccountsResult struct {
	Users  []HostUserFact  `json:"users"`
	Groups []HostGroupFact `json:"groups"`
}

// HostUserFact is one passwd entry.
type HostUserFact struct {
	Name  string `json:"name"`
	UID   uint32 `json:"uid"`
	GID   uint32 `json:"gid"`
	Home  string `json:"home"`
	Shell string `json:"shell"`
}

// HostGroupFact is one group entry.
type HostGroupFact struct {
	Name    string   `json:"name"`
	GID     uint32   `json:"gid"`
	Members []string `json:"members"`
}

// StateAuthKeysResult is the reply to state.authkeys: the digest of the
// user's authorized_keys ("" when empty), its key entries in file order,
// and the key pairs generated for the user (their public halves).
type StateAuthKeysResult struct {
	Digest    string         `json:"digest"`
	Entries   []AuthKeyEntry `json:"entries"`
	Generated []GeneratedKey `json:"generated"`
}

// AuthKeyEntry is one key line of authorized_keys.
type AuthKeyEntry struct {
	Fingerprint string `json:"fingerprint"`
	Type        string `json:"type"`
	Comment     string `json:"comment"`
	Disabled    bool   `json:"disabled"`
}

// GeneratedKey is a key pair the daemon generated for a user.
type GeneratedKey struct {
	Path      string `json:"path"`
	PublicKey string `json:"public_key"`
}

// FsScanned is the daemon's report of one completed scan (event
// fs.scanned): every finding it saw, deduplicated by key. ResolveBefore is
// set by a complete full scan: findings last seen before it (the previous
// complete full scan) are no longer there. The control plane keeps the
// findings (control/app/monitor).
type FsScanned struct {
	Mode          string      `json:"mode"`
	Complete      bool        `json:"complete"`
	StartedAt     int64       `json:"started_at"`
	ResolveBefore int64       `json:"resolve_before,omitempty"`
	Findings      []FsFinding `json:"findings"`
}

// FsFinding is one finding of a scan report.
type FsFinding struct {
	Key      string `json:"key"`
	Kind     string `json:"kind"`
	Subject  string `json:"subject"`
	Detail   string `json:"detail"`
	Severity string `json:"severity"`
	Declared bool   `json:"declared,omitempty"`
}
