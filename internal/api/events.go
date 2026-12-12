package api

// Daemon event kinds another process acts on. The daemon publishes them
// with these constants and the CTL service subscribes with the same ones
// (control/app/reconcile TriggerKinds), so a renamed or misspelled kind
// fails to compile instead of silently never matching; archtest checks
// every subscribed kind is published by the daemon.
const (
	// systemd signals for the watched units (app/event WatchUnits)
	EventUnitState = "unit.state"
	EventUnitJob   = "unit.job"
	EventUnitFiles = "unit.files"

	// an airctl-owned machine object drifted (app/owned)
	EventOwnedDrift = "owned.drift"
	// a plan was committed (app/plan)
	EventPlanApply = "plan.apply"

	// service record and lifecycle changes (app/service)
	EventServiceCreated         = "service.created"
	EventServiceUpdated         = "service.updated"
	EventServiceDeleted         = "service.deleted"
	EventServiceDesired         = "service.desired"
	EventServiceInstalled       = "service.installed"
	EventServiceUninstalled     = "service.uninstalled"
	EventServiceRegistered      = "service.registered"
	EventServiceAdopted         = "service.adopted"
	EventServiceStart           = "service.start"
	EventServiceStop            = "service.stop"
	EventServiceRestart         = "service.restart"
	EventServiceEnable          = "service.enable"
	EventServiceDisable         = "service.disable"
	EventServiceBackup          = "service.backup"
	EventServiceUnsafeContract  = "service.unsafe_contract"
	EventServiceRunAsApproved   = "service.run_as_approved"
	EventServiceRunAsRevoked    = "service.run_as_revoked"
	EventServiceSandboxApproved = "service.sandbox_approved"
	EventServiceSandboxRevoked  = "service.sandbox_revoked"
)
