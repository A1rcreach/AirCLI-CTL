package api

// Event kinds: "<source>.<fact>", the fact a past participle or
// "<noun>_failed" (service.started, group.member_added,
// gateway.load_failed); an event never reuses an op's imperative name.
// Every kind published across the planes is a constant here.
//
// Event kinds a module acts on. The publisher (the host agent or the control
// service) and the subscriber use these constants, so a renamed or
// misspelled kind fails to compile instead of silently never matching;
// archtest checks every subscribed kind is published where it is
// expected (control/app/reconcile TriggerKinds by the host agent,
// BusinessKinds by the control service).
const (
	// a notification draft the host agent hands to the control service's inbox
	// (data: the api.NotifyDraft JSON; read by control/app/feed)
	EventNotifyDraft = "notify.drafted"

	// the host agent finished startup recovery (subject "journal", data the
	// summary; app/wiring Scheduler)
	EventAgentRecovered = "agent.recovered"
	// a package was installed (app/system apt.install)
	EventAptInstalled = "apt.installed"
	// an sshd setting was applied (control/app/sshd)
	EventSshdUpdated = "sshd.updated"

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
	EventManagedFileDrifted = "managed_file.drifted"
	// a plan was committed (app/plan)
	EventPlanApplied = "plan.applied"

	// service record and lifecycle changes (the control service's
	// control/app/service, after the change committed)
	EventServiceCreated             = "service.created"
	EventServiceUpdated             = "service.updated"
	EventServiceDeleted             = "service.deleted"
	EventServiceDesiredStateChanged = "service.desired_state_changed"
	EventServiceInstalled           = "service.installed"
	EventServiceUninstalled         = "service.uninstalled"
	EventServiceRegistered          = "service.registered"
	EventServiceAdopted             = "service.adopted"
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
	EventServiceRunAsGranted     = "service.run_as_granted"
	EventServiceRunAsRevoked     = "service.run_as_revoked"
	EventServiceSandboxGranted   = "service.sandbox_granted"
	EventServiceSandboxRevoked   = "service.sandbox_revoked"

	// host user and group changes (the control service's control/app/account,
	// after the change committed)
	EventHostUserCreated     = "host_user.created"
	EventHostUserDeleted     = "host_user.deleted"
	EventHostUserDisabled    = "host_user.disabled"
	EventHostUserEnabled     = "host_user.enabled"
	EventHostUserSudoGranted = "host_user.sudo_granted"
	EventHostUserSudoRevoked = "host_user.sudo_revoked"
	EventGroupCreated        = "group.created"
	EventGroupDeleted        = "group.deleted"
	EventGroupMemberAdded    = "group.member_added"
	EventGroupMemberRemoved  = "group.member_removed"

	// SSH key changes (the control service's control/app/sshkey, after the
	// change committed)
	EventSSHKeyAdded     = "sshkey.added"
	EventSSHKeyDisabled  = "sshkey.disabled"
	EventSSHKeyEnabled   = "sshkey.enabled"
	EventSSHKeyRevoked   = "sshkey.revoked"
	EventSSHKeyRotated   = "sshkey.rotated"
	EventSSHKeyGenerated = "sshkey.generated"

	// secret changes (the control service's control/app/secret, after the
	// change committed); after a rotation the bound services are
	// re-delivered the new version
	EventSecretUpdated = "secret.updated"
	EventSecretRotated = "secret.rotated"
	EventSecretDeleted = "secret.deleted"
	EventSecretPruned  = "secret.pruned"
	// the host agent's scan report (app/monitor), read by control/app/monitor
	EventMonitorScanned      = "monitor.scanned"
	EventMonitorScannedChunk = "monitor.scanned_chunk"
	// a new warning finding (control/app/monitor)
	EventMonitorFinding = "monitor.finding_raised"
	// link CA certificate revocations (control/app/cert; data
	// api.CertRevoked): the CTL link's certificate was revoked and the
	// next one issued (written when the plan committed), its revocation
	// failed, a remote CLI certificate was revoked
	EventCertChannelRevoked      = "cert.channel_revoked"
	EventCertChannelRevokeFailed = "cert.channel_revoke_failed"
	EventCertRemoteCLIRevoked    = "cert.remote_cli_revoked"
	// gateway module (control/app/gateway)
	EventGatewaySiteUpdated = "gateway.site_updated"
	EventGatewaySiteDeleted = "gateway.site_deleted"
	EventGatewayApplied     = "gateway.applied"
	// the control service's placement loop (control/app/gateway): a pass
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
	// the gateway program's process, the control service's child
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

// Reconcile's events about a service (source=ctl, subject the service):
// its drift appeared or changed (data: the drift summary), it converged
// again, an automatic correction was paused by the frequency budget, a
// correction failed or completed (data: the actions and the reason).
const (
	EventServiceDrifted              = "service.drifted"
	EventServiceConverged            = "service.converged"
	EventServiceCorrectionSuppressed = "service.correction_suppressed"
	EventServiceCorrectionFailed     = "service.correction_failed"
	EventServiceCorrected            = "service.corrected"
)

// ServicePhaseChange is the data of EventServicePhaseChanged.
type ServicePhaseChange struct {
	Phase    string `json:"phase"`
	Previous string `json:"previous"`
}

// The notice of role member's new managed template (control/app/policy;
// subject "member", data api.AccessTemplateChanged): a new template is
// pending, or an administrator dismissed it, or member was reset to it
// (adopted).
const EventAccessTemplateChanged = "access.template_changed"

// The outcomes of a receipt-first restart (app/module SelfRestart) of the
// control service (subject the unit, data the receipt's operation id); a
// failure also notifies the administrators.
const (
	EventControlRestarted     = "control.restarted"
	EventControlRestartFailed = "control.restart_failed"
)

// Notification topics that are not also event kinds (an event kind that
// notifies is its own topic). Each topic has the catalog keys
// notify.<topic>.title and, with a body, notify.<topic>.body.
const (
	TopicMonitorScanIncomplete  = "monitor.scan_incomplete"
	TopicMonitorQueueOverflowed = "monitor.queue_overflowed"
	TopicJournalRecovered       = "journal.recovered"
	TopicCertRenewalFailed      = "cert.renewal_failed"
	TopicCertExpiring           = "cert.expiring"
	TopicSecretRotated          = "secret.rotated"
	// TopicMonitorAlert is a service's alert rule firing (subject the
	// service; resolved when it stops).
	TopicMonitorAlert = "monitor.alert"
	// TopicMonitorFinding is the prefix of a monitor finding's topic:
	// monitor.<finding kind>.
	TopicMonitorFinding = "monitor."

	// Backup lifecycle notification topics.
	TopicBackupRunFailed            = "backup.run.failed"
	TopicBackupRunConsecutiveFailed = "backup.run.consecutive_failed"
	TopicBackupVerifyFailed         = "backup.verify.failed"
	TopicBackupMisfireSkipped       = "backup.misfire.skipped"
	TopicBackupTargetUnreachable    = "backup.target.unreachable"
	TopicBackupRestoreDrillOverdue  = "backup.restore_drill.overdue"
	TopicBackupRetentionBlocked     = "backup.retention.blocked"
	TopicBackupGCFailed             = "backup.gc.failed"
)

// NotifyDraft is the wire form of a notification the host agent hands to the
// control service (the data of an EventNotifyDraft event). The control service
// validates it (control/domain/notify) before it enters the inbox.
type NotifyDraft struct {
	Topic     string         `json:"topic"`
	Severity  string         `json:"severity"` // NotifyInfo|NotifyWarn|NotifyError|NotifyCritical
	Subject   string         `json:"subject"`
	Title     Text           `json:"title"`
	Body      Text           `json:"body"` // Key "" = no body
	Audience  NotifyAudience `json:"audience"`
	DedupeKey string         `json:"dedupe_key,omitempty"` // empty = never merged
}

// NotifyAudience is who a draft is for: Kind NotifyAdmins (no Name), or
// "account" / "role" with the account or role name in Name.
type NotifyAudience struct {
	Kind string `json:"kind"`
	Name string `json:"name,omitempty"`
}

// Severities and the administrators' audience of a NotifyDraft.
const (
	NotifyInfo     = "info"
	NotifyWarn     = "warning"
	NotifyError    = "error"
	NotifyCritical = "critical"
	NotifyAdmins   = "admins"
)
