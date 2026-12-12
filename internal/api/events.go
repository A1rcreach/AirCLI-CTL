package api

// Event kinds a module acts on. The publisher (the daemon or the CTL
// service) and the subscriber use these constants, so a renamed or
// misspelled kind fails to compile instead of silently never matching;
// archtest checks every subscribed kind is published where it is
// expected (control/app/reconcile TriggerKinds by the daemon,
// BusinessKinds by the CTL service).
const (
	// systemd signals for the watched units (app/event WatchUnits)
	EventUnitState = "unit.state"
	EventUnitJob   = "unit.job"
	EventUnitFiles = "unit.files"

	// an airctl-owned machine object drifted (app/owned)
	EventOwnedDrift = "owned.drift"
	// a plan was committed (app/plan)
	EventPlanApply = "plan.apply"
	// a secret got a new current version (app/secret); the CTL service
	// re-delivers it to the bound services
	EventSecretRotated = "secret.rotated"

	// service record and lifecycle changes (the CTL service's
	// control/app/service, after the change committed)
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
	EventServiceRedelivered     = "service.redelivered"
	EventServiceRunAsApproved   = "service.run_as_approved"
	EventServiceRunAsRevoked    = "service.run_as_revoked"
	EventServiceSandboxApproved = "service.sandbox_approved"
	EventServiceSandboxRevoked  = "service.sandbox_revoked"
)
