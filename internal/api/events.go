package api

// Event kinds a module acts on. The publisher (the daemon or the CTL
// service) and the subscriber use these constants, so a renamed or
// misspelled kind fails to compile instead of silently never matching;
// archtest checks every subscribed kind is published where it is
// expected (control/app/reconcile TriggerKinds by the daemon,
// BusinessKinds by the CTL service).
const (
	// a notification draft the daemon hands to the CTL service's inbox
	// (data: the api.NotifyDraft JSON; read by control/app/feed)
	EventNotifyDraft = "notify.draft"

	// systemd signals for the watched units (app/event WatchUnits)
	EventUnitState = "unit.state"
	EventUnitJob   = "unit.job"
	EventUnitFiles = "unit.files"

	// an airctl-owned machine object drifted (app/owned)
	EventOwnedDrift = "owned.drift"
	// a plan was committed (app/plan)
	EventPlanApply = "plan.apply"

	// service record and lifecycle changes (the CTL service's
	// control/app/service, after the change committed)
	EventServiceCreated     = "service.created"
	EventServiceUpdated     = "service.updated"
	EventServiceDeleted     = "service.deleted"
	EventServiceDesired     = "service.desired"
	EventServiceInstalled   = "service.installed"
	EventServiceUninstalled = "service.uninstalled"
	EventServiceRegistered  = "service.registered"
	EventServiceAdopted     = "service.adopted"
	EventServiceStart       = "service.start"
	EventServiceStop        = "service.stop"
	EventServiceRestart     = "service.restart"
	EventServiceEnable      = "service.enable"
	EventServiceDisable     = "service.disable"
	EventServiceBackup      = "service.backup"
	EventServiceRedelivered = "service.redelivered"
	// EventServiceRedeliverFailed: a queued re-delivery failed; it stays
	// queued for the loop's next pass (data: the secret, its version and
	// the error code).
	EventServiceRedeliverFailed = "service.redeliver_failed"
	EventServiceRunAsApproved   = "service.run_as_approved"
	EventServiceRunAsRevoked    = "service.run_as_revoked"
	EventServiceSandboxApproved = "service.sandbox_approved"
	EventServiceSandboxRevoked  = "service.sandbox_revoked"

	// host user and group changes (the CTL service's control/app/account,
	// after the change committed)
	EventUserCreated       = "user.created"
	EventUserDeleted       = "user.deleted"
	EventUserDisable       = "user.disable"
	EventUserEnable        = "user.enable"
	EventUserSudoGranted   = "user.sudo_granted"
	EventUserSudoRevoked   = "user.sudo_revoked"
	EventGroupCreated      = "group.created"
	EventGroupDeleted      = "group.deleted"
	EventGroupAddMember    = "group.add_member"
	EventGroupRemoveMember = "group.remove_member"

	// SSH key changes (the CTL service's control/app/sshkey, after the
	// change committed)
	EventSSHKeyAdd      = "sshkey.add"
	EventSSHKeyDisable  = "sshkey.disable"
	EventSSHKeyEnable   = "sshkey.enable"
	EventSSHKeyRevoke   = "sshkey.revoke"
	EventSSHKeyRotate   = "sshkey.rotate"
	EventSSHKeyGenerate = "sshkey.generate"

	// secret changes (the CTL service's control/app/secret, after the
	// change committed); after a rotation the bound services are
	// re-delivered the new version
	EventSecretSet     = "secret.set"
	EventSecretRotated = "secret.rotated"
	EventSecretDeleted = "secret.deleted"
	EventSecretPruned  = "secret.pruned"
	// the daemon's scan report (app/monitor), read by control/app/monitor
	EventFsScanned = "fs.scanned"
	// a new warning finding (control/app/monitor)
	EventMonitorFinding = "monitor.finding"
	// gateway module (control/app/gateway)
	EventGatewaySiteSet    = "gateway.site.set"
	EventGatewaySiteDelete = "gateway.site.delete"
	EventGatewayApplied    = "gateway.applied"
	// the CTL service's placement loop (control/app/gateway): a pass
	// places the applied sites' certificates and loads them again when
	// the gateway runs a new process or a certificate was installed.
	// EventGatewayPlacementFailed at every failed pass (subject the
	// gateway unit, data the failure's kind), with one notification to
	// the administrators per run of failures; EventGatewayPlacementRecovered
	// at the first success after such a run.
	EventGatewayPlacementFailed    = "gateway.placement_failed"
	EventGatewayPlacementRecovered = "gateway.placement_recovered"
	// a load (gateway apply or a placement pass) failed or its health
	// check did: EventGatewayLoadFailed (data the failure's kind), then
	// the last effective configuration is placed, loaded and checked
	// again: EventGatewayRolledBack, or EventGatewayRollbackFailed with a
	// notification naming the commands to repair it by hand
	EventGatewayLoadFailed     = "gateway.load_failed"
	EventGatewayRolledBack     = "gateway.rolled_back"
	EventGatewayRollbackFailed = "gateway.rollback_failed"
	// the outcome of a receipt-first gateway uninstall (app/plan Gateway;
	// subject the unit, data the receipt's operation id); a failure was
	// rolled back whole and also notifies the administrators
	EventGatewayUninstalled     = "gateway.uninstalled"
	EventGatewayUninstallFailed = "gateway.uninstall_failed"
)

// NotifyDraft is the wire form of a notification the daemon hands to the
// CTL service (the data of an EventNotifyDraft event). The CTL service
// validates it (control/domain/notify) before it enters the inbox.
type NotifyDraft struct {
	Topic     string         `json:"topic"`
	Severity  string         `json:"severity"` // NotifyInfo|NotifyWarn|NotifyError
	Subject   string         `json:"subject"`
	Title     string         `json:"title"`
	Body      string         `json:"body"`
	Audience  NotifyAudience `json:"audience"`
	DedupeKey string         `json:"dedupe_key,omitempty"` // empty = never merged
}

// NotifyAudience is who a draft is for: Kind NotifyAdmins (no Name), or
// "user" / "role" with the account or role name in Name.
type NotifyAudience struct {
	Kind string `json:"kind"`
	Name string `json:"name,omitempty"`
}

// Severities and the administrators' audience of a NotifyDraft.
const (
	NotifyInfo   = "info"
	NotifyWarn   = "warn"
	NotifyError  = "error"
	NotifyAdmins = "admins"
)
