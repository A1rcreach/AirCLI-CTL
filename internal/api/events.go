package api

// Event kinds: "<source>.<fact>", the fact a past participle or
// "<noun>_failed" (service.started, group.member_added,
// gateway.load_failed); an event never reuses an op's imperative name.
// Every kind published across the planes is a constant here.
//
// Event kinds a module acts on. The publisher (the daemon or the CTL
// service) and the subscriber use these constants, so a renamed or
// misspelled kind fails to compile instead of silently never matching;
// archtest checks every subscribed kind is published where it is
// expected (control/app/reconcile TriggerKinds by the daemon,
// BusinessKinds by the CTL service).
const (
	// a notification draft the daemon hands to the CTL service's inbox
	// (data: the api.NotifyDraft JSON; read by control/app/feed)
	EventNotifyDraft = "notify.drafted"

	// the daemon finished startup recovery (subject "journal", data the
	// summary; app/wiring Scheduler)
	EventDaemonRecovered = "daemon.recovered"
	// a package was installed (app/system apt.install)
	EventAptInstalled = "apt.installed"
	// an sshd setting was applied (control/app/sshd)
	EventSshdSet = "sshd.set"

	// systemd signals for the watched units (app/event WatchUnits)
	EventUnitState = "unit.state_changed"
	EventUnitJob   = "unit.job_finished"
	EventUnitFiles = "unit.files_changed"

	// a runtime's availability changed (app/observe's probe loop; subject
	// "runtimes", data the api.StateHostResult runtimes JSON)
	EventHostRuntimeChanged = "host.runtime_changed"
	// a runtime object of a registered service changed (subject the
	// service), or a runtime's change feed was subscribed again (subject
	// the runtime): a cue to observe again (app/observe Watch)
	EventRuntimeObjectChanged = "runtime.object_changed"
	// an admin started a stopped runtime's engine (subject the runtime;
	// control/app/runtimes)
	EventRuntimeStarted = "runtime.started"

	// an airctl-owned machine object drifted (app/owned)
	EventOwnedDrift = "owned.drifted"
	// a plan was committed (app/plan)
	EventPlanApplied = "plan.applied"

	// service record and lifecycle changes (the CTL service's
	// control/app/service, after the change committed)
	EventServiceCreated     = "service.created"
	EventServiceUpdated     = "service.updated"
	EventServiceDeleted     = "service.deleted"
	EventServiceDesiredSet  = "service.desired_set"
	EventServiceInstalled   = "service.installed"
	EventServiceUninstalled = "service.uninstalled"
	EventServiceRegistered  = "service.registered"
	EventServiceAdopted     = "service.adopted"
	// an extension write was applied (subject the service, or the
	// runtime of a runtime-scope extension; data the extension's name)
	EventServiceExtApplied = "service.ext.applied"
	// a long extension task ended (subject the runtime and the
	// extension, "docker image.pull"; data the receipt's operation id)
	EventServiceExtDone     = "service.ext.done"
	EventServiceExtFailed   = "service.ext.failed"
	EventServiceStarted     = "service.started"
	EventServiceStopped     = "service.stopped"
	EventServiceRestarted   = "service.restarted"
	EventServiceReloaded    = "service.reloaded"
	EventServiceEnabled     = "service.enabled"
	EventServiceDisabled    = "service.disabled"
	EventServiceBackedUp    = "service.backed_up"
	EventServiceRedelivered = "service.redelivered"
	// EventServiceRedeliveryFailed: a queued re-delivery failed; it stays
	// queued for the loop's next pass (data: the secret, its version and
	// the error code).
	EventServiceRedeliveryFailed = "service.redelivery_failed"
	EventServiceRunAsApproved    = "service.run_as_approved"
	EventServiceRunAsRevoked     = "service.run_as_revoked"
	EventServiceSandboxApproved  = "service.sandbox_approved"
	EventServiceSandboxRevoked   = "service.sandbox_revoked"

	// host user and group changes (the CTL service's control/app/account,
	// after the change committed)
	EventUserCreated        = "user.created"
	EventUserDeleted        = "user.deleted"
	EventUserDisabled       = "user.disabled"
	EventUserEnabled        = "user.enabled"
	EventUserSudoGranted    = "user.sudo_granted"
	EventUserSudoRevoked    = "user.sudo_revoked"
	EventGroupCreated       = "group.created"
	EventGroupDeleted       = "group.deleted"
	EventGroupMemberAdded   = "group.member_added"
	EventGroupMemberRemoved = "group.member_removed"

	// SSH key changes (the CTL service's control/app/sshkey, after the
	// change committed)
	EventSSHKeyAdded     = "sshkey.added"
	EventSSHKeyDisabled  = "sshkey.disabled"
	EventSSHKeyEnabled   = "sshkey.enabled"
	EventSSHKeyRevoked   = "sshkey.revoked"
	EventSSHKeyRotated   = "sshkey.rotated"
	EventSSHKeyGenerated = "sshkey.generated"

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
	EventMonitorFinding = "monitor.finding_raised"
	// link CA certificate revocations (control/app/cert; data
	// api.CertRevoked): the CTL link's certificate was revoked and the
	// next one issued (written when the plan committed), its revocation
	// failed, a remote CLI certificate was revoked
	EventCertLinkRevoked      = "cert.link_revoked"
	EventCertLinkRevokeFailed = "cert.link_revoke_failed"
	EventCertRemoteRevoked    = "cert.remote_revoked"
	// gateway module (control/app/gateway)
	EventGatewaySiteSet     = "gateway.site_set"
	EventGatewaySiteDeleted = "gateway.site_deleted"
	EventGatewayApplied     = "gateway.applied"
	// the CTL service's placement loop (control/app/gateway): a pass
	// places the applied sites' certificates and loads them again when
	// a new generation of the gateway's process is ready or a certificate
	// was installed.
	// EventGatewayPlacementFailed at every failed pass (subject the
	// "gateway", data the failure's kind), with one notification to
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
	// the gateway program's process, the CTL service's child
	// (control/app/gateway, reported by control/adapter/procsup; subject
	// "gateway"): a generation became ready (data its number), a ready
	// generation ended (data how), a generation could not be started or
	// did not become ready (data the failure's kind; the administrators
	// are notified). The supervisor starts the next one after a backoff.
	EventGatewayProcessStarted = "gateway.process_started"
	EventGatewayProcessExited  = "gateway.process_exited"
	EventGatewayProcessFailed  = "gateway.process_failed"
	// the gateway program's file was replaced and a new generation took
	// over without a gap (data "<old>-><new>"; the old one drains), or
	// did not (data the failure's kind; the old one keeps serving, the
	// administrators are notified)
	EventGatewayUpgraded      = "gateway.upgraded"
	EventGatewayUpgradeFailed = "gateway.upgrade_failed"
)

// The runtime phase of a reconciled service differs from the one the
// last reconcile pass observed (control/app/reconcile; subject the
// service, data ServicePhaseChange): a crash, a stop outside airctl, a
// start after an install. The web console follows it on /api/events.
const EventServicePhaseChanged = "service.phase_changed"

// ServicePhaseChange is the data of EventServicePhaseChanged.
type ServicePhaseChange struct {
	Phase    string `json:"phase"`
	Previous string `json:"previous"`
}

// The notice of user's new factory template (control/app/policy; subject
// "user", data api.PolicyFactoryChanged): a new template is pending, or
// an administrator dismissed it, or user was reset to it (adopted).
const EventPolicyFactoryChanged = "policy.factory_changed"

// The outcomes of a receipt-first restart (app/module SelfRestart) of the
// CTL service (subject the unit, data the receipt's operation id); a
// failure also notifies the administrators.
const (
	EventCTLRestarted     = "ctl.restarted"
	EventCTLRestartFailed = "ctl.restart_failed"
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
