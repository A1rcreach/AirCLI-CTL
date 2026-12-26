package api

import (
	"encoding/json"
	"fmt"
	"reflect"
)

// Op names one API operation.
type Op string

const (
	OpIdentityWhoami Op = "identity.whoami"
	OpSystemHealth   Op = "system.health"
	OpSystemStatus   Op = "system.status"
	OpSystemEvents   Op = "system.events"

	OpServiceCreate          Op = "service.create"
	OpServiceUpdate          Op = "service.update"
	OpServiceEnable          Op = "service.enable"
	OpServiceShow            Op = "service.show"
	OpServiceDelete          Op = "service.delete"
	OpServiceInstall         Op = "service.install"
	OpServiceStart           Op = "service.start"
	OpServiceStop            Op = "service.stop"
	OpServiceRestart         Op = "service.restart"
	OpServiceReload          Op = "service.reload"
	OpServiceStats           Op = "service.stats"
	OpServiceCandidates      Op = "service.candidates"
	OpServiceDisable         Op = "service.disable"
	OpServiceUninstall       Op = "service.uninstall"
	OpServiceList            Op = "service.list"
	OpServiceStatus          Op = "service.status"
	OpServiceLogs            Op = "service.logs"
	OpServiceBuiltinList     Op = "service.builtin.list"
	OpServiceUnit            Op = "service.unit"
	OpServiceBackup          Op = "service.backup"
	OpServiceAdopt           Op = "service.adopt"
	OpServiceRegister        Op = "service.register"
	OpServiceRunAsGrant      Op = "service.run_as.grant"
	OpServiceRunAsRevoke     Op = "service.run_as.revoke"
	OpServiceSandboxGrant    Op = "service.sandbox.grant"
	OpServiceSandboxRevoke   Op = "service.sandbox.revoke"
	OpServiceDesiredStateSet Op = "service.desired_state.set"

	// OpRuntimeList reports every runtime's availability.
	OpRuntimeList Op = "runtime.list"
	// OpRuntimeStart starts a runtime that is installed but stopped (its
	// engine; a plan step runtime.start).
	OpRuntimeStart Op = "runtime.start"
	// OpRuntimeDockerInventory lists the Docker engine's images, networks
	// and volumes.
	OpRuntimeDockerInventory Op = "runtime.docker.inventory"
	// OpRuntimeExtTask reads a long extension task (an image pull) by its
	// receipt's operation id: its state and log.
	OpRuntimeExtTask Op = "runtime.ext.task"
	// OpServiceExport renders a managed Docker service's container as a
	// docker run command and a compose service (read only: airctl never
	// runs either).
	OpServiceExport Op = "service.export"

	OpReconcilePlan  Op = "reconcile.plan"
	OpReconcileApply Op = "reconcile.apply"
	// OpReconcileCorrect applies the automatic corrections of one service
	// (the reconciler's own request, principal system:reconcile).
	OpReconcileCorrect Op = "reconcile.correct"
	// OpServiceRedeliver re-delivers a rotated secret to one service (the
	// rotation's own request, principal system:secret-rotation).
	OpServiceRedeliver Op = "service.redeliver"
	// OpServiceDiscoverySync applies one step of Docker discovery's plan
	// (register, refresh or collect one object's service; discovery's own
	// request, principal system:discovery).
	OpServiceDiscoverySync Op = "service.discovery.sync"
	OpSecretSet            Op = "secret.set"
	OpSecretRotate         Op = "secret.rotate"
	OpSecretList           Op = "secret.list"
	OpSecretShow           Op = "secret.show"
	OpSecretDelete         Op = "secret.delete"
	OpSecretPrune          Op = "secret.prune"
	// OpReconcileStatus reads the persisted drift of the last pass.
	OpReconcileStatus Op = "reconcile.status"

	OpNotifyList            Op = "notify.list"
	OpNotifyCount           Op = "notify.count"
	OpNotifyRead            Op = "notify.read"
	OpNotifyUnread          Op = "notify.unread"
	OpNotifyReadAll         Op = "notify.read_all"
	OpNotifyChannelCreate   Op = "notify.channel.create"
	OpNotifyChannelList     Op = "notify.channel.list"
	OpNotifyChannelGet      Op = "notify.channel.get"
	OpNotifyChannelUpdate   Op = "notify.channel.update"
	OpNotifyChannelDelete   Op = "notify.channel.delete"
	OpNotifyChannelTest     Op = "notify.channel.test"
	OpNotifyPipelineStatus  Op = "notify.pipeline.status"
	OpNotifyRouteCreate     Op = "notify.route.create"
	OpNotifyRouteList       Op = "notify.route.list"
	OpNotifyRouteGet        Op = "notify.route.get"
	OpNotifyRouteUpdate     Op = "notify.route.update"
	OpNotifyRouteDelete     Op = "notify.route.delete"
	OpNotifyRoutePreview    Op = "notify.route.preview"
	OpNotifySilenceCreate   Op = "notify.silence.create"
	OpNotifySilenceList     Op = "notify.silence.list"
	OpNotifySilenceGet      Op = "notify.silence.get"
	OpNotifySilenceUpdate   Op = "notify.silence.update"
	OpNotifySilenceDelete   Op = "notify.silence.delete"
	OpNotifyInhibitCreate   Op = "notify.inhibit.create"
	OpNotifyInhibitList     Op = "notify.inhibit.list"
	OpNotifyInhibitGet      Op = "notify.inhibit.get"
	OpNotifyInhibitUpdate   Op = "notify.inhibit.update"
	OpNotifyInhibitDelete   Op = "notify.inhibit.delete"
	OpNotifyDeliveryList    Op = "notify.delivery.list"
	OpNotifyDeliveryGet     Op = "notify.delivery.get"
	OpNotifyDeliveryReplay  Op = "notify.delivery.replay"
	OpNotifyDeliveryDiscard Op = "notify.delivery.discard"

	OpServiceDiscoveryItems     Op = "service.discovery.items"
	OpServiceDiscoveryConfigGet Op = "service.discovery.config.get"
	OpServiceDiscoveryConfigSet Op = "service.discovery.config.set"
	// OpServiceDiscoveryPending lists the runtime objects discovery sees
	// and what it does with each (registered, pending, skipped and why).
	OpServiceDiscoveryPending Op = "service.discovery.pending"
	// OpServiceDiscoveryIgnore keeps discovery off an object (or lets it
	// back on).
	OpServiceDiscoveryIgnore Op = "service.discovery.ignore"
	// OpServiceDiscoveryRun runs one discovery pass now.
	OpServiceDiscoveryRun    Op = "service.discovery.run"
	OpServiceMonitorFindings Op = "service.monitor.findings"
	OpServiceMonitorScan     Op = "service.monitor.scan"
	OpServiceMonitorCheck    Op = "service.monitor.check"
	OpServiceMonitorObserve  Op = "service.monitor.observe"
	OpServiceMonitorQuery    Op = "service.monitor.query"
	OpServiceMonitorCatalog  Op = "service.monitor.catalog"
	OpServiceMonitorAlerts   Op = "service.monitor.alerts"

	OpHostUserCreate     Op = "host_user.create"
	OpHostUserDelete     Op = "host_user.delete"
	OpHostUserDisable    Op = "host_user.disable"
	OpHostUserEnable     Op = "host_user.enable"
	OpHostUserList       Op = "host_user.list"
	OpHostUserShow       Op = "host_user.show"
	OpHostUserSudoGrant  Op = "host_user.sudo.grant"
	OpHostUserSudoRevoke Op = "host_user.sudo.revoke"

	OpGroupCreate       Op = "group.create"
	OpGroupDelete       Op = "group.delete"
	OpGroupMemberAdd    Op = "group.member.add"
	OpGroupMemberRemove Op = "group.member.remove"
	OpGroupList         Op = "group.list"

	OpSSHKeyList     Op = "sshkey.list"
	OpSSHKeyAdd      Op = "sshkey.add"
	OpSSHKeyDisable  Op = "sshkey.disable"
	OpSSHKeyEnable   Op = "sshkey.enable"
	OpSSHKeyRevoke   Op = "sshkey.revoke"
	OpSSHKeyRotate   Op = "sshkey.rotate"
	OpSSHKeyGenerate Op = "sshkey.generate"
	OpSSHKeyPrune    Op = "sshkey.prune"

	OpSshdShow Op = "sshd.show"
	OpSshdSet  Op = "sshd.set"
	// OpStateSshd reads the machine's sshd state for the control service (internal).
	OpStateSshd Op = "state.sshd"
	// OpStateOwned reads the host agent's owned ledger and its drift for the
	// control service (internal).
	OpStateOwned Op = "state.owned"
	// OpStateService reads what the machine reports for the services on
	// it, with the host's listeners (internal; machine facts only, no
	// desired state).
	OpStateService Op = "state.service"
	// OpStateUnits reads the state of units by name, registered to a
	// service or not (built-in services; a unit name before a create)
	// (internal).
	OpStateUnits Op = "state.units"
	// OpStateLogs reads a registered service's logs by cursor (internal).
	OpStateLogs Op = "state.logs"
	// OpStateStats samples a registered service's resources (internal).
	OpStateStats Op = "state.stats"
	// OpStateCollect reads registered services through the collection
	// layer: vital signs and, when asked, resource samples (internal; the
	// control plane's time series).
	OpStateCollect Op = "state.collect"
	// OpStateCandidates lists the objects of every runtime a service
	// could adopt (internal).
	OpStateCandidates Op = "state.candidates"
	// OpStateObject observes one runtime object by its reference, whether
	// or not a service records it (internal; what a registration or
	// adoption records).
	OpStateObject Op = "state.object"
	// OpStateProcess reads one live process an adoption would take over
	// (internal; with the values of the environment variables asked for).
	OpStateProcess Op = "state.process"
	// OpStateExt answers an extension read (internal; the control service's
	// generated service.ext.* and runtime.ext.* reads forward it).
	OpStateExt Op = "state.ext"
	// OpExtStart starts a long extension task, receipt first (internal):
	// the outcome is the event service.ext.done or service.ext.failed.
	OpExtStart Op = "ext.start"
	// OpStateExtTask reads a long task's state and log (internal).
	OpStateExtTask Op = "state.ext.task"
	// OpStateRuntimes probes every runtime's availability now
	// (internal; the layout of state.host is static, this is not).
	OpStateRuntimes Op = "state.runtimes"
	// OpStateDockerInventory lists the Docker engine's images, networks
	// and volumes (internal).
	OpStateDockerInventory Op = "state.docker.inventory"
	// OpStateHost reads the host agent's fixed layout the control service
	// renders for: the install root, the ops identity, the credential
	// launcher and airctl's own directories and units (internal). It is
	// fixed while the host agent runs: a reader may keep it.
	OpStateHost Op = "state.host"
	// OpStateRoots reads the service roots as they are configured now
	// (internal). Admins change them at any time
	// (service.discovery.config.set): a reader reads them per use and
	// never keeps them.
	OpStateRoots Op = "state.roots"
	// OpStateBackupStream streams a deterministic tar for a service or whitelisted host_paths (internal).
	OpStateBackupStream Op = "state.backup.stream"
	// OpStateRestoreStream restores a decrypted tar stream into a service or host_paths (internal).
	OpStateRestoreStream Op = "state.restore.stream"
	// OpStateAccounts reads the host's users and groups (passwd and group;
	// internal): the control service checks and lists accounts from it.
	OpStateAccounts Op = "state.accounts"
	// OpStateAuthKeys reads a user's authorized_keys entries and the key
	// pairs generated for the user (internal).
	OpStateAuthKeys Op = "state.authkeys"
	// OpEventsFetch reads the host agent's outbox after the control service's
	// cursor, waiting up to wait_ms for a first event (internal).
	OpEventsFetch Op = "events.fetch"
	// OpEventsAck tells the host agent the control service saved the events
	// through a sequence; the host agent drops them (internal).
	OpEventsAck Op = "events.ack"

	OpAptInstall Op = "apt.install"

	// audit.exec.* is the host agent's execution audit: what the host agent ran.
	OpAuditExecList   Op = "audit.exec.list"
	OpAuditExecVerify Op = "audit.exec.verify"
	OpAuditExecFlush  Op = "audit.exec.flush"
	// audit.authz.* is the authorization audit: the control service's chain of
	// decisions (intent) and their results.
	OpAuditAuthzList   Op = "audit.authz.list"
	OpAuditAuthzVerify Op = "audit.authz.verify"

	OpAccessShow         Op = "access.show"
	OpAccessRoleCreate   Op = "access.role.create"
	OpAccessRoleDelete   Op = "access.role.delete"
	OpAccessRoleShow     Op = "access.role.show"
	OpAccessRoleHistory  Op = "access.role.history"
	OpAccessRoleEdit     Op = "access.role.edit"
	OpAccessRoleReset    Op = "access.role.reset"
	OpAccessRoleRollback Op = "access.role.rollback"
	OpAccessExplain      Op = "access.explain"
	OpAccessGrantCreate  Op = "access.grant.create"
	OpAccessGrantList    Op = "access.grant.list"
	OpAccessGrantRevoke  Op = "access.grant.revoke"

	OpBackupStatus              Op = "backup.status"
	OpBackupTargetList          Op = "backup.target.list"
	OpBackupTargetShow          Op = "backup.target.show"
	OpBackupTargetCreate        Op = "backup.target.create"
	OpBackupTargetUpdate        Op = "backup.target.update"
	OpBackupTargetDelete        Op = "backup.target.delete"
	OpBackupTargetProbe         Op = "backup.target.probe"
	OpBackupRecoveryKeyStatus   Op = "backup.recovery_key.status"
	OpBackupRecoveryKeyInit     Op = "backup.recovery_key.init"
	OpBackupRecoveryKeyConfirm  Op = "backup.recovery_key.confirm"
	OpBackupRecoveryKeyRotate   Op = "backup.recovery_key.rotate"
	OpBackupPolicyList          Op = "backup.policy.list"
	OpBackupPolicyShow          Op = "backup.policy.show"
	OpBackupPolicyCreate        Op = "backup.policy.create"
	OpBackupPolicyUpdate        Op = "backup.policy.update"
	OpBackupPolicyEnable        Op = "backup.policy.enable"
	OpBackupPolicyDisable       Op = "backup.policy.disable"
	OpBackupPolicyDelete        Op = "backup.policy.delete"
	OpBackupPolicyPreview       Op = "backup.policy.preview"
	OpBackupRunStart            Op = "backup.run.start"
	OpBackupRunCancel           Op = "backup.run.cancel"
	OpBackupRunList             Op = "backup.run.list"
	OpBackupRunShow             Op = "backup.run.show"
	OpBackupSnapshotList        Op = "backup.snapshot.list"
	OpBackupSnapshotShow        Op = "backup.snapshot.show"
	OpBackupSnapshotVerify      Op = "backup.snapshot.verify"
	OpBackupSnapshotPin         Op = "backup.snapshot.pin"
	OpBackupSnapshotUnpin       Op = "backup.snapshot.unpin"
	OpBackupSnapshotDelete      Op = "backup.snapshot.delete"
	OpBackupSnapshotDrillReport Op = "backup.snapshot.drill.report"
)

// Spec describes an operation on the wire: its params type and framing.
// Its authorization mode and effect are declared by the owning module's
// operation table (app/module.OpDef).
type Spec struct {
	Plane    Plane      // owning plane (PlaneControl or PlaneHost); required
	Locality Locality   // execution locality (LocalityHubGlobal or LocalityNodeLocal); required
	Effect   Effect     // state effect (EffectRead, EffectWrite, or EffectSelfService); required
	New      func() any // returns a pointer to a zero params value
	Stream   bool       // may send several responses
	// Session: the operation owns its connection until its final
	// response and reads session.input frames from it (session.go).
	Session bool
	// Sensitive params are projected through the generated field policy
	// before they are hashed, logged or journaled.
	Sensitive bool
	// Confirm is the web confirmation tier of a daemon operation, which
	// the control service forwards and enforces (the control service's own
	// operations declare theirs in their definitions).
	Confirm Confirm
	// Resource is what the operation acts on: access.check and
	// access.explain build the params naming a resource from it, and
	// the definitions' resource loaders agree with it.
	Resource Target
	// Meta is the daemon operation's authorization metadata. The
	// control plane reads this table exclusively. Control-plane
	// operations leave it empty and take metadata from their module
	// table. apigen generates it from the daemon operation tables.
	Meta OpMeta
	// Result is the type of the result (of each message, for a stream):
	// both dispatchers refuse to send a handler's answer of another type,
	// and the contract (tools/apigen) describes it.
	Result reflect.Type
}

func p[T any]() func() any { return func() any { return new(T) } }

func res[T any]() reflect.Type { return reflect.TypeFor[T]() }

// Conforms checks a handler's answer to op is of the declared result
// type: a different type is a defect of the handler, reported as
// AIR-INTERNAL instead of reaching the client.
func (s Spec) Conforms(op Op, v any) error {
	if t := reflect.TypeOf(v); t != s.Result {
		return ErrorText(CodeInternal, DetailOf(CodeInternal), fmt.Sprintf("%s answered %v, not its result type %v", op, t, s.Result))
	}
	return nil
}

// Ops is the complete operation table. Anything not listed is rejected.
var Ops = withExtensions(map[Op]Spec{
	OpIdentityWhoami:            {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[Empty](), Result: res[WhoamiResult]()},
	OpIdentityLogin:             {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[LoginParams](), Sensitive: true, Result: res[LoginResult]()},
	OpIdentityTOTPBegin:         {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[Empty](), Result: res[TOTPBeginResult]()},
	OpIdentityTOTPConfirm:       {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[TOTPCodeParams](), Sensitive: true, Result: res[OpResult]()},
	OpIdentityTOTPDisable:       {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[TOTPDisableParams](), Sensitive: true, Resource: Target{Kind: ResourceAccount, Field: "account"}, Result: res[OpResult]()},
	OpIdentityLogout:            {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[LogoutParams](), Sensitive: true, Result: res[OpResult]()},
	OpIdentitySessionList:       {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[SessionListParams](), Resource: Target{Kind: ResourceSession, Field: "account"}, Result: res[SessionListResult]()},
	OpIdentitySessionRevoke:     {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[SessionRevokeParams](), Resource: Target{Kind: ResourceSession, Field: "id"}, Result: res[OpResult]()},
	OpIdentitySessionRevokeAll:  {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[SessionRevokeAllParams](), Resource: Target{Kind: ResourceSession, Field: "account"}, Result: res[OpResult]()},
	OpIdentityPasswd:            {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[PasswdParams](), Sensitive: true, Resource: Target{Kind: ResourceAccount, Field: "account"}, Result: res[OpResult]()},
	OpIdentityAccountList:       {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSystem}, Result: res[[]AccountInfo]()},
	OpIdentityAccountCreate:     {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[AccountCreateParams](), Resource: Target{Kind: ResourceAccount, Field: "name"}, Result: res[OpResult]()},
	OpIdentityAccountDelete:     {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NameParams](), Resource: Target{Kind: ResourceAccount, Field: "name"}, Result: res[OpResult]()},
	OpIdentityAccountDisable:    {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NameParams](), Resource: Target{Kind: ResourceAccount, Field: "name"}, Result: res[OpResult]()},
	OpIdentityAccountEnable:     {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NameParams](), Resource: Target{Kind: ResourceAccount, Field: "name"}, Result: res[OpResult]()},
	OpIdentityAccountBind:       {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[AccountBindParams](), Resource: Target{Kind: ResourceAccount, Field: "name"}, Result: res[OpResult]()},
	OpIdentityAccountUnbind:     {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NameParams](), Resource: Target{Kind: ResourceAccount, Field: "name"}, Result: res[OpResult]()},
	OpIdentityGroupCreate:       {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[IdentityGroupCreateParams](), Resource: Target{Kind: ResourceSystem}, Result: res[OpResult]()},
	OpIdentityGroupList:         {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSystem}, Result: res[[]IdentityGroupInfo]()},
	OpIdentityGroupDelete:       {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NameParams](), Resource: Target{Kind: ResourceSystem, Field: "name"}, Result: res[OpResult]()},
	OpIdentityGroupMemberAdd:    {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[IdentityGroupMemberParams](), Resource: Target{Kind: ResourceAccount, Field: "account"}, Result: res[OpResult]()},
	OpIdentityGroupMemberRemove: {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[IdentityGroupMemberParams](), Resource: Target{Kind: ResourceAccount, Field: "account"}, Result: res[OpResult]()},
	OpIdentityAccountAttrSet:    {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[AccountAttrSetParams](), Resource: Target{Kind: ResourceAccount, Field: "name"}, Result: res[OpResult]()},
	OpIdentityAccountAttrList:   {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[AccountAttrListParams](), Resource: Target{Kind: ResourceAccount, Field: "name"}, Result: res[[]AccountAttr]()},
	OpIdentityTokenCreate:       {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[APITokenCreateParams](), Result: res[APITokenCreated]()},
	OpIdentityTokenList:         {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[APITokenListParams](), Resource: Target{Kind: ResourceSession, Field: "account"}, Result: res[[]APITokenInfo]()},
	OpIdentityTokenRevoke:       {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[APITokenRevokeParams](), Resource: Target{Kind: ResourceSession, Field: "id"}, Result: res[OpResult]()},
	OpSSOAccountCreate:          {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[SSOAccountCreateParams](), Sensitive: true, Resource: Target{Kind: ResourceSystem}, Result: res[SSOAccountInfo]()},
	OpSSOAccountList:            {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSystem}, Result: res[[]SSOAccountInfo]()},
	OpSSOAccountDelete:          {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NameParams](), Resource: Target{Kind: ResourceSystem}, Result: res[OpResult]()},
	OpSSOAccountGroupsSet:       {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[SSOAccountGroupsSetParams](), Resource: Target{Kind: ResourceSystem}, Result: res[OpResult]()},
	OpSSOSessionList:            {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSystem}, Result: res[[]SSOSessionInfo]()},
	OpSSOSessionRevoke:          {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[SSOSessionRevokeParams](), Resource: Target{Kind: ResourceSystem}, Result: res[OpResult]()},
	OpSSOKeyRotate:              {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[Empty](), Resource: Target{Kind: ResourceSystem}, Result: res[SSOKeyRotateResult]()},
	OpSSOOIDCClientList:         {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSystem}, Result: res[[]OIDCClientInfo]()},
	OpSSOOIDCClientCreate:       {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[OIDCClientCreateParams](), Resource: Target{Kind: ResourceSystem, Field: "id"}, Result: res[OIDCClientCreated]()},
	OpSSOOIDCClientDelete:       {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NameParams](), Resource: Target{Kind: ResourceSystem, Field: "name"}, Result: res[OpResult]()},
	OpSSOOIDCKeyList:            {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[OIDCKeyListParams](), Resource: Target{Kind: ResourceSystem}, Result: res[[]OIDCKeyInfo]()},
	OpSSOOIDCKeyRotate:          {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[OIDCKeyRotateParams](), Resource: Target{Kind: ResourceSystem}, Result: res[OIDCKeyInfo]()},
	OpNodeTelemetryLatest:       {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceNode}, Result: res[[]NodeTelemetrySnapshot]()},
	OpNodeTelemetrySeries:       {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[NodeTelemetrySeriesParams](), Resource: Target{Kind: ResourceNode, Field: "node_id"}, Result: res[NodeTelemetrySeriesResult]()},
	OpNodeTelemetryTraffic:      {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[NodeTelemetryTrafficParams](), Resource: Target{Kind: ResourceNode}, Result: res[[]NodeTrafficMonthly]()},
	OpNodeTelemetryStream:       {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[NodeTelemetryStreamParams](), Stream: true, Resource: Target{Kind: ResourceNode, Field: "node_id"}, Result: res[NodeTelemetrySnapshot]()},
	OpNodeTelemetryTop:          {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[NodeTelemetryTopParams](), Resource: Target{Kind: ResourceNode, Field: "node_id"}, Result: res[NodeTelemetryTopResult]()},
	OpJITGrantRequest:           {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[JITGrantRequestParams](), Resource: Target{Kind: ResourceNode, Field: "node_id"}, Result: res[JITGrantInfo]()},
	OpJITGrantRevoke:            {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[JITGrantRevokeParams](), Resource: Target{Kind: ResourceNode}, Result: res[OpResult]()},
	OpJITGrantList:              {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[JITGrantListParams](), Resource: Target{Kind: ResourceNode, Field: "node_id"}, Result: res[[]JITGrantInfo]()},
	OpSystemHealth:              {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[Empty](), Result: res[HealthResult]()},
	OpSystemStatus:              {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[Empty](), Result: res[StatusResult]()},
	OpSystemEvents:              {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[EventsParams](), Stream: true, Result: res[[]Event]()},

	OpServiceCreate:          {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[ServiceCreateParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[OpResult]()},
	OpServiceUpdate:          {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[ServiceUpdateParams](), Resource: Target{Kind: ResourceService, Field: "spec.name"}, Result: res[OpResult]()},
	OpServiceEnable:          {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[NameParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[OpResult]()},
	OpServiceShow:            {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[NameParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[ServiceShowResult]()},
	OpServiceDelete:          {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[NameParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[OpResult]()},
	OpServiceInstall:         {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[NameParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[OpResult]()},
	OpServiceStart:           {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[NameParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[OpResult]()},
	OpServiceStop:            {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[NameParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[OpResult]()},
	OpServiceRestart:         {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[NameParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[OpResult]()},
	OpServiceReload:          {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[NameParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[OpResult]()},
	OpServiceStats:           {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[NameParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[Sample]()},
	OpServiceCandidates:      {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[Empty](), Result: res[CandidatesResult]()},
	OpServiceDisable:         {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[NameParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[OpResult]()},
	OpServiceUninstall:       {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[ServiceUninstallParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[OpResult]()},
	OpServiceList:            {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[Empty](), Result: res[ServiceListResult]()},
	OpServiceStatus:          {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[NameParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[ServiceInfo]()},
	OpServiceLogs:            {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[ServiceLogsParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[LogsResult]()},
	OpServiceBuiltinList:     {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[Empty](), Result: res[BuiltinListResult]()},
	OpServiceUnit:            {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[NameParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[UnitTextResult]()},
	OpServiceBackup:          {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[ServiceBackupParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[OpResult]()},
	OpServiceRestore:         {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[ServiceRestoreParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[OpResult]()},
	OpServiceTemplateList:    {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[Empty](), Result: res[ServiceTemplateListResult]()},
	OpServiceAdopt:           {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[ServiceAdoptParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[ServiceAdoptResult]()},
	OpRuntimeList:            {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSystem}, Result: res[RuntimeListResult]()},
	OpRuntimeStart:           {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[RuntimeStartParams](), Resource: Target{Kind: ResourceSystem}, Result: res[OpResult]()},
	OpRuntimeDockerInventory: {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSystem}, Result: res[DockerInventory]()},
	OpRuntimeExtTask:         {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[ExtTaskParams](), Resource: Target{Kind: ResourceSystem}, Result: res[ExtTaskResult]()},
	OpServiceExport:          {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[NameParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[ServiceExportResult]()},
	OpServiceComposeHistory:  {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[ServiceConfigHistoryParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[ConfigHistoryResult]()},
	OpServiceComposeShow:     {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[ServiceConfigShowParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[ConfigVersionResult]()},
	OpServiceComposeImport:   {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[ComposeImportParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[ComposeImportResult]()},
	OpServiceComposePreview:  {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[ComposePreviewParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[ConfigDiffPlan]()},
	OpServiceComposeSet:      {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[ComposeSetParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[OpResult]()},
	OpServiceUnitHistory:     {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[ServiceConfigHistoryParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[ConfigHistoryResult]()},
	OpServiceUnitShow:        {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[ServiceConfigShowParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[ConfigVersionResult]()},
	OpServiceUnitPreview:     {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[UnitPreviewParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[ConfigDiffPlan]()},
	OpServiceUnitApply:       {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[UnitApplyParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[OpResult]()},
	OpServiceRegister:        {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[ServiceRegisterParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[OpResult]()},
	OpServiceRunAsGrant:      {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[GrantRunAsParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[OpResult]()},
	OpServiceRunAsRevoke:     {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[NameParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[OpResult]()},
	OpServiceSandboxGrant:    {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[GrantSandboxParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[OpResult]()},
	OpServiceSandboxRevoke:   {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[NameParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[OpResult]()},
	OpServiceDesiredStateSet: {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[ServiceSetDesiredParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[OpResult]()},

	OpSecretSet:    {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[SecretSetParams](), Sensitive: true, Resource: Target{Kind: ResourceSecret, Field: "name"}, Result: res[OpResult]()},
	OpSecretRotate: {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[SecretSetParams](), Sensitive: true, Resource: Target{Kind: ResourceSecret, Field: "name"}, Result: res[OpResult]()},
	OpSecretList:   {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[Empty](), Result: res[SecretListResult]()},
	OpSecretShow:   {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[NameParams](), Resource: Target{Kind: ResourceSecret, Field: "name"}, Result: res[SecretInfo]()},
	OpSecretDelete: {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[NameParams](), Resource: Target{Kind: ResourceSecret, Field: "name"}, Result: res[OpResult]()},
	OpSecretPrune:  {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[NameParams](), Resource: Target{Kind: ResourceSecret, Field: "name"}, Result: res[OpResult]()},

	OpReconcilePlan:    {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[ReconcilePlanParams](), Resource: Target{Kind: ResourceService}, Result: res[PlanResult]()},
	OpReconcileApply:   {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[ReconcileApplyParams](), Resource: Target{Kind: ResourceService, Field: "plan_id"}, Result: res[ApplyResult]()},
	OpReconcileCorrect: {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[ReconcileCorrectParams](), Resource: Target{Kind: ResourceService, Field: "service"}, Result: res[OpResult]()},
	OpServiceRedeliver: {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[ServiceRedeliverParams](), Resource: Target{Kind: ResourceService, Field: "service"}, Result: res[OpResult]()},
	OpReconcileStatus:  {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[ReconcilePlanParams](), Resource: Target{Kind: ResourceService}, Result: res[ReconcileStatusResult]()},

	OpNotifyList:            {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[NotifyListParams](), Resource: Target{Kind: ResourceNotification}, Result: res[NotifyListResult]()},
	OpNotifyCount:           {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceNotification}, Result: res[NotifyCountResult]()},
	OpNotifyRead:            {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectSelfService, New: p[NotifyIDsParams](), Resource: Target{Kind: ResourceNotification}, Result: res[NotifyMarkResult]()},
	OpNotifyUnread:          {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectSelfService, New: p[NotifyIDsParams](), Resource: Target{Kind: ResourceNotification}, Result: res[NotifyMarkResult]()},
	OpNotifyReadAll:         {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectSelfService, New: p[Empty](), Resource: Target{Kind: ResourceNotification}, Result: res[NotifyMarkResult]()},
	OpNotifyChannelCreate:   {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NotifyChannelCreateParams](), Resource: Target{Kind: ResourceNotification}, Sensitive: true, Result: res[NotifyChannelInfo]()},
	OpNotifyChannelList:     {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceNotification}, Result: res[NotifyChannelListResult]()},
	OpNotifyChannelGet:      {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[NotifyChannelIDParams](), Resource: Target{Kind: ResourceNotification}, Result: res[NotifyChannelInfo]()},
	OpNotifyChannelUpdate:   {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NotifyChannelUpdateParams](), Resource: Target{Kind: ResourceNotification}, Sensitive: true, Result: res[NotifyChannelInfo]()},
	OpNotifyChannelDelete:   {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NotifyChannelIDParams](), Resource: Target{Kind: ResourceNotification}, Result: res[OpResult]()},
	OpNotifyChannelTest:     {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NotifyChannelIDParams](), Resource: Target{Kind: ResourceNotification}, Result: res[NotifyChannelTestResult]()},
	OpNotifyPipelineStatus:  {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceNotification}, Result: res[NotifyPipelineStatusResult]()},
	OpNotifyRouteCreate:     {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NotifyRouteCreateParams](), Resource: Target{Kind: ResourceNotification}, Result: res[NotifyRouteInfo]()},
	OpNotifyRouteList:       {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceNotification}, Result: res[NotifyRouteListResult]()},
	OpNotifyRouteGet:        {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[NotifyRouteIDParams](), Resource: Target{Kind: ResourceNotification}, Result: res[NotifyRouteInfo]()},
	OpNotifyRouteUpdate:     {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NotifyRouteUpdateParams](), Resource: Target{Kind: ResourceNotification}, Result: res[NotifyRouteInfo]()},
	OpNotifyRouteDelete:     {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NotifyRouteIDParams](), Resource: Target{Kind: ResourceNotification}, Result: res[OpResult]()},
	OpNotifyRoutePreview:    {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[NotifyRoutePreviewParams](), Resource: Target{Kind: ResourceNotification}, Result: res[NotifyRoutePreviewResult]()},
	OpNotifySilenceCreate:   {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NotifySilenceCreateParams](), Resource: Target{Kind: ResourceNotification}, Result: res[NotifySilenceInfo]()},
	OpNotifySilenceList:     {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceNotification}, Result: res[NotifySilenceListResult]()},
	OpNotifySilenceGet:      {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[NotifySilenceIDParams](), Resource: Target{Kind: ResourceNotification}, Result: res[NotifySilenceInfo]()},
	OpNotifySilenceUpdate:   {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NotifySilenceUpdateParams](), Resource: Target{Kind: ResourceNotification}, Result: res[NotifySilenceInfo]()},
	OpNotifySilenceDelete:   {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NotifySilenceIDParams](), Resource: Target{Kind: ResourceNotification}, Result: res[OpResult]()},
	OpNotifyInhibitCreate:   {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NotifyInhibitCreateParams](), Resource: Target{Kind: ResourceNotification}, Result: res[NotifyInhibitInfo]()},
	OpNotifyInhibitList:     {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceNotification}, Result: res[NotifyInhibitListResult]()},
	OpNotifyInhibitGet:      {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[NotifyInhibitIDParams](), Resource: Target{Kind: ResourceNotification}, Result: res[NotifyInhibitInfo]()},
	OpNotifyInhibitUpdate:   {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NotifyInhibitUpdateParams](), Resource: Target{Kind: ResourceNotification}, Result: res[NotifyInhibitInfo]()},
	OpNotifyInhibitDelete:   {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NotifyInhibitIDParams](), Resource: Target{Kind: ResourceNotification}, Result: res[OpResult]()},
	OpNotifyDeliveryList:    {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[NotifyDeliveryListParams](), Resource: Target{Kind: ResourceNotification}, Result: res[NotifyDeliveryListResult]()},
	OpNotifyDeliveryGet:     {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[NotifyDeliveryIDParams](), Resource: Target{Kind: ResourceNotification}, Result: res[NotifyDeliveryGetResult]()},
	OpNotifyDeliveryReplay:  {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NotifyDeliveryBatchParams](), Resource: Target{Kind: ResourceNotification}, Result: res[NotifyDeliveryBatchResult]()},
	OpNotifyDeliveryDiscard: {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NotifyDeliveryBatchParams](), Resource: Target{Kind: ResourceNotification}, Result: res[NotifyDeliveryBatchResult]()},

	OpBackupStatus:              {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSystem}, Result: res[BackupStatusResult]()},
	OpBackupTargetList:          {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSystem}, Result: res[BackupTargetListResult]()},
	OpBackupTargetShow:          {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[BackupIDParams](), Resource: Target{Kind: ResourceSystem}, Result: res[BackupTargetInfo]()},
	OpBackupTargetCreate:        {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[BackupTargetCreateParams](), Resource: Target{Kind: ResourceSystem}, Sensitive: true, Result: res[BackupTargetInfo]()},
	OpBackupTargetUpdate:        {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[BackupTargetUpdateParams](), Resource: Target{Kind: ResourceSystem}, Sensitive: true, Result: res[BackupTargetInfo]()},
	OpBackupTargetDelete:        {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[BackupIDParams](), Resource: Target{Kind: ResourceSystem}, Result: res[OpResult]()},
	OpBackupTargetProbe:         {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[BackupIDParams](), Resource: Target{Kind: ResourceSystem}, Result: res[BackupTargetProbeResult]()},
	OpBackupRecoveryKeyStatus:   {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSystem}, Result: res[BackupRecoveryKeyStatusResult]()},
	OpBackupRecoveryKeyInit:     {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[BackupRecoveryKeyInitParams](), Resource: Target{Kind: ResourceSystem}, Result: res[BackupRecoveryKeyInitResult]()},
	OpBackupRecoveryKeyConfirm:  {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[BackupRecoveryKeyConfirmParams](), Resource: Target{Kind: ResourceSystem}, Result: res[BackupRecoveryKeyInfo]()},
	OpBackupRecoveryKeyRotate:   {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[BackupRecoveryKeyInitParams](), Resource: Target{Kind: ResourceSystem}, Result: res[BackupRecoveryKeyInitResult]()},
	OpBackupPolicyList:          {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSystem}, Result: res[BackupPolicyListResult]()},
	OpBackupPolicyShow:          {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[BackupIDParams](), Resource: Target{Kind: ResourceSystem}, Result: res[BackupPolicyInfo]()},
	OpBackupPolicyCreate:        {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[BackupPolicyCreateParams](), Resource: Target{Kind: ResourceSystem}, Result: res[BackupPolicyInfo]()},
	OpBackupPolicyUpdate:        {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[BackupPolicyUpdateParams](), Resource: Target{Kind: ResourceSystem}, Result: res[BackupPolicyInfo]()},
	OpBackupPolicyEnable:        {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[BackupIDParams](), Resource: Target{Kind: ResourceSystem}, Result: res[BackupPolicyInfo]()},
	OpBackupPolicyDisable:       {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[BackupIDParams](), Resource: Target{Kind: ResourceSystem}, Result: res[BackupPolicyInfo]()},
	OpBackupPolicyDelete:        {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[BackupIDParams](), Resource: Target{Kind: ResourceSystem}, Result: res[OpResult]()},
	OpBackupPolicyPreview:       {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[BackupIDParams](), Resource: Target{Kind: ResourceSystem}, Result: res[BackupPolicyPreviewResult]()},
	OpBackupRunStart:            {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[BackupRunStartParams](), Resource: Target{Kind: ResourceSystem}, Result: res[BackupRunInfo]()},
	OpBackupRunCancel:           {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[BackupIDParams](), Resource: Target{Kind: ResourceSystem}, Result: res[OpResult]()},
	OpBackupRunList:             {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[BackupRunListParams](), Resource: Target{Kind: ResourceSystem}, Result: res[BackupRunListResult]()},
	OpBackupRunShow:             {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[BackupIDParams](), Resource: Target{Kind: ResourceSystem}, Result: res[BackupRunInfo]()},
	OpBackupSnapshotList:        {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[BackupSnapshotListParams](), Resource: Target{Kind: ResourceSystem}, Result: res[BackupSnapshotListResult]()},
	OpBackupSnapshotShow:        {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[BackupIDParams](), Resource: Target{Kind: ResourceSystem}, Result: res[BackupSnapshotInfo]()},
	OpBackupSnapshotVerify:      {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[BackupIDParams](), Resource: Target{Kind: ResourceSystem}, Result: res[BackupSnapshotInfo]()},
	OpBackupSnapshotPin:         {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[BackupIDParams](), Resource: Target{Kind: ResourceSystem}, Result: res[BackupSnapshotInfo]()},
	OpBackupSnapshotUnpin:       {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[BackupIDParams](), Resource: Target{Kind: ResourceSystem}, Result: res[BackupSnapshotInfo]()},
	OpBackupSnapshotDelete:      {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[BackupIDParams](), Resource: Target{Kind: ResourceSystem}, Result: res[OpResult]()},
	OpBackupSnapshotDrillReport: {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[BackupSnapshotDrillReportParams](), Resource: Target{Kind: ResourceSystem}, Result: res[BackupSnapshotInfo]()},

	OpServiceDiscoveryItems:     {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[MonitorItemsParams](), Result: res[MonitorItemsResult]()},
	OpServiceDiscoveryConfigGet: {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[Empty](), Result: res[DiscoveryConfigResult]()},
	OpServiceDiscoveryConfigSet: {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[DiscoveryConfigParams](), Confirm: ConfirmStandard, Result: res[DiscoveryConfigResult]()},
	OpServiceDiscoveryPending:   {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[Empty](), Result: res[DiscoveryPendingResult]()},
	OpServiceDiscoveryIgnore:    {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[DiscoveryIgnoreParams](), Result: res[DiscoveryIgnoreResult]()},
	OpServiceDiscoveryRun:       {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[Empty](), Result: res[DiscoveryRunResult]()},
	OpServiceDiscoverySync:      {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[ServiceDiscoverySyncParams](), Resource: Target{Kind: ResourceService, Field: "service"}, Result: res[OpResult]()},
	OpServiceMonitorFindings:    {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[MonitorFindingsParams](), Resource: Target{Kind: ResourceSystem}, Result: res[MonitorFindingsResult]()},
	OpServiceMonitorScan:        {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[MonitorScanParams](), Confirm: ConfirmStandard, Result: res[MonitorScanInfo]()},
	OpServiceMonitorCheck:       {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[MonitorCheckParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[MonitorCheckResult]()},
	OpServiceMonitorObserve:     {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[MonitorObserveParams](), Result: res[MonitorObserveResult]()},
	OpServiceMonitorQuery:       {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[MonitorQueryParams](), Resource: Target{Kind: ResourceService, Field: "name"}, Result: res[MonitorQueryResult]()},
	OpServiceMonitorCatalog:     {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSystem}, Result: res[MonitorCatalogResult]()},
	OpServiceMonitorAlerts:      {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSystem}, Result: res[MonitorAlertsResult]()},

	OpHostUserCreate:     {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[UserCreateParams](), Resource: Target{Kind: ResourceHostUser, Field: "name"}, Result: res[OpResult]()},
	OpHostUserDelete:     {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[NameParams](), Resource: Target{Kind: ResourceHostUser, Field: "name"}, Result: res[OpResult]()},
	OpHostUserDisable:    {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[NameParams](), Resource: Target{Kind: ResourceHostUser, Field: "name"}, Result: res[OpResult]()},
	OpHostUserEnable:     {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[NameParams](), Resource: Target{Kind: ResourceHostUser, Field: "name"}, Result: res[OpResult]()},
	OpHostUserList:       {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[UserListParams](), Result: res[[]UserInfo]()},
	OpHostUserShow:       {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[NameParams](), Resource: Target{Kind: ResourceHostUser, Field: "name"}, Result: res[UserInfo]()},
	OpHostUserSudoGrant:  {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[NameParams](), Resource: Target{Kind: ResourceHostUser, Field: "name"}, Result: res[OpResult]()},
	OpHostUserSudoRevoke: {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[NameParams](), Resource: Target{Kind: ResourceHostUser, Field: "name"}, Result: res[OpResult]()},

	OpGroupCreate:       {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[NameParams](), Resource: Target{Kind: ResourceGroup, Field: "name"}, Result: res[OpResult]()},
	OpGroupDelete:       {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[NameParams](), Resource: Target{Kind: ResourceGroup, Field: "name"}, Result: res[OpResult]()},
	OpGroupMemberAdd:    {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[GroupMemberParams](), Resource: Target{Kind: ResourceGroup, Field: "group"}, Result: res[OpResult]()},
	OpGroupMemberRemove: {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[GroupMemberParams](), Resource: Target{Kind: ResourceGroup, Field: "group"}, Result: res[OpResult]()},
	OpGroupList:         {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[Empty](), Result: res[[]GroupInfo]()},

	OpSSHKeyList:     {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[SSHKeyListParams](), Resource: Target{Kind: ResourceSSHKey, Field: "host_user"}, Result: res[[]SSHKeyInfo]()},
	OpSSHKeyAdd:      {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[SSHKeyAddParams](), Resource: Target{Kind: ResourceSSHKey, Field: "host_user"}, Result: res[OpResult]()},
	OpSSHKeyDisable:  {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[SSHKeyRefParams](), Resource: Target{Kind: ResourceSSHKey, Field: "host_user"}, Result: res[OpResult]()},
	OpSSHKeyEnable:   {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[SSHKeyRefParams](), Resource: Target{Kind: ResourceSSHKey, Field: "host_user"}, Result: res[OpResult]()},
	OpSSHKeyRevoke:   {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[SSHKeyRefParams](), Resource: Target{Kind: ResourceSSHKey, Field: "host_user"}, Result: res[OpResult]()},
	OpSSHKeyRotate:   {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[SSHKeyRotateParams](), Resource: Target{Kind: ResourceSSHKey, Field: "host_user"}, Result: res[OpResult]()},
	OpSSHKeyGenerate: {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[SSHKeyGenerateParams](), Resource: Target{Kind: ResourceSSHKey, Field: "host_user"}, Result: res[SSHKeyGenerateResult]()},
	OpSSHKeyPrune:    {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[UserParams](), Resource: Target{Kind: ResourceSSHKey, Field: "host_user"}, Result: res[OpResult]()},

	OpSshdShow:             {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSystem}, Result: res[SshdResult]()},
	OpSshdSet:              {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[SshdSetParams](), Resource: Target{Kind: ResourceSystem}, Result: res[OpResult]()},
	OpStateSshd:            {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSystem}, Result: res[SshdResult]()},
	OpStateOwned:           {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSystem}, Result: res[OwnedResult]()},
	OpStateService:         {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[StateServiceParams](), Resource: Target{Kind: ResourceSystem}, Result: res[StateServiceResult]()},
	OpStateUnits:           {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[StateUnitsParams](), Resource: Target{Kind: ResourceSystem}, Result: res[StateUnitsResult]()},
	OpStateLogs:            {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[StateLogsParams](), Resource: Target{Kind: ResourceSystem}, Result: res[LogsResult]()},
	OpStateStats:           {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[StateStatsParams](), Resource: Target{Kind: ResourceSystem}, Result: res[Sample]()},
	OpStateCollect:         {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[StateCollectParams](), Resource: Target{Kind: ResourceSystem}, Result: res[StateCollectResult]()},
	OpStateCandidates:      {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSystem}, Result: res[CandidatesResult]()},
	OpStateObject:          {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[StateObjectParams](), Resource: Target{Kind: ResourceSystem}, Result: res[StateObjectResult]()},
	OpStateProcess:         {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[StateProcessParams](), Resource: Target{Kind: ResourceSystem}, Result: res[ProcessSnapshot]()},
	OpStateExt:             {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[ExtCall](), Resource: Target{Kind: ResourceSystem}, Result: res[ExtAnswer]()},
	OpSessionExec:          {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[ExecCall](), Stream: true, Session: true, Resource: Target{Kind: ResourceSystem}, Result: res[ExecFrame]()},
	OpExtStart:             {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[ExtCall](), Resource: Target{Kind: ResourceSystem}, Result: res[OpResult]()},
	OpStateExtTask:         {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[ExtTaskParams](), Resource: Target{Kind: ResourceSystem}, Result: res[ExtTaskResult]()},
	OpStateHost:            {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSystem}, Result: res[StateHostResult]()},
	OpStateHostTelemetry:   {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[StateHostTelemetryParams](), Stream: true, Resource: Target{Kind: ResourceSystem}, Result: res[HostMetricsEnvelope]()},
	OpStateHostTop:         {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[StateHostTopParams](), Resource: Target{Kind: ResourceSystem}, Result: res[NodeTelemetryTopResult]()},
	OpStateRoots:           {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSystem}, Result: res[StateRootsResult]()},
	OpStateBackupStream:    {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[StateBackupStreamParams](), Stream: true, Resource: Target{Kind: ResourceSystem}, Result: res[StateBackupStreamFrame]()},
	OpStateRestoreStream:   {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[StateRestoreStreamParams](), Stream: true, Session: true, Resource: Target{Kind: ResourceSystem}, Result: res[StateRestoreStreamResult]()},
	OpStateRuntimes:        {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSystem}, Result: res[RuntimeListResult]()},
	OpStateDockerInventory: {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSystem}, Result: res[DockerInventory]()},
	OpStateAccounts:        {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSystem}, Result: res[StateAccountsResult]()},
	OpStateAuthKeys:        {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[UserParams](), Resource: Target{Kind: ResourceSystem}, Result: res[StateAuthKeysResult]()},
	OpEventsFetch:          {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[EventsFetchParams](), Resource: Target{Kind: ResourceSystem}, Result: res[[]Event]()},
	OpEventsAck:            {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[EventsAckParams](), Resource: Target{Kind: ResourceSystem}, Result: res[Empty]()},

	OpGatewaySiteList:   {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSite}, Result: res[GatewaySiteListResult]()},
	OpGatewaySiteSet:    {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[GatewaySiteSetParams](), Resource: Target{Kind: ResourceSite, Field: "site.name"}, Result: res[OpResult]()},
	OpGatewaySiteDelete: {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[NameParams](), Resource: Target{Kind: ResourceSite, Field: "name"}, Result: res[OpResult]()},
	OpGatewayApply:      {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[GatewayApplyParams](), Resource: Target{Kind: ResourceSite}, Result: res[OpResult]()},
	OpGatewayStatus:     {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSite}, Result: res[GatewayStatusResult]()},
	OpGatewayHistory:    {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[GatewayHistoryParams](), Resource: Target{Kind: ResourceSite}, Result: res[ConfigHistoryResult]()},
	OpGatewayShow:       {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[GatewayShowParams](), Resource: Target{Kind: ResourceSite}, Result: res[ConfigVersionResult]()},
	OpGatewayPreview:    {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[GatewayPreviewParams](), Resource: Target{Kind: ResourceSite}, Result: res[ConfigDiffPlan]()},
	OpGatewayRollback:   {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[GatewayRollbackParams](), Resource: Target{Kind: ResourceSite}, Result: res[OpResult]()},

	OpSystemControlRestart:      {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[Empty](), Confirm: ConfirmCritical, Resource: Target{Kind: ResourceSystem}, Result: res[Receipt]()},
	OpSystemControlRekey:        {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[Empty](), Confirm: ConfirmCritical, Resource: Target{Kind: ResourceSystem}, Result: res[Receipt]()},
	OpSystemControlRekeyPromote: {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[Empty](), Resource: Target{Kind: ResourceSystem}, Result: res[Receipt]()},
	OpSystemConfigShow:          {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSystem}, Result: res[SystemConfigResult]()},
	OpSettingCatalog:            {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[SettingCatalogParams](), Resource: Target{Kind: ResourceSetting}, Result: res[SettingCatalogResult]()},
	OpSettingShow:               {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSetting}, Result: res[SettingShowResult]()},
	OpSettingSet:                {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectSelfService, New: p[SettingSetParams](), Resource: Target{Kind: ResourceSetting, Field: "key"}, Result: res[SettingWriteResult]()},
	OpSettingReset:              {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectSelfService, New: p[SettingResetParams](), Resource: Target{Kind: ResourceSetting}, Result: res[SettingWriteResult]()},
	OpSettingSystemShow:         {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSetting}, Result: res[SettingSystemShowResult]()},
	OpSettingSystemSet:          {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[SettingSetParams](), Resource: Target{Kind: ResourceSetting, Field: "key"}, Result: res[SystemSettingValue]()},
	OpSettingLockSet:            {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[SettingLockSetParams](), Resource: Target{Kind: ResourceSetting, Field: "key"}, Result: res[SettingLockResult]()},
	OpSettingLockClear:          {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[SettingKeyParams](), Resource: Target{Kind: ResourceSetting, Field: "key"}, Result: res[OpResult]()},
	OpSystemAgentSettings:       {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSystem}, Result: res[AgentSettingsResult]()},
	OpSystemChannelCerts:        {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSystem}, Result: res[ChannelCertsResult]()},
	OpSystemCertKeygen:          {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[CertKeygenParams](), Resource: Target{Kind: ResourceSystem}, Result: res[CertKeygenResult]()},
	OpSystemCertPlace:           {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[CertPlaceParams](), Resource: Target{Kind: ResourceSystem}, Result: res[CertPlaceResult]()},
	OpSystemCertPrune:           {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[CertPruneParams](), Resource: Target{Kind: ResourceSystem}, Result: res[CertPruneResult]()},
	OpSystemRemoteVerify:        {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[RemoteVerifyParams](), Resource: Target{Kind: ResourceSystem}, Result: res[RemoteVerifyResult]()},

	OpCertChannelList:     {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceChannelCert}, Result: res[ChannelCertsResult]()},
	OpCertChannelRevoke:   {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[CertChannelRevokeParams](), Resource: Target{Kind: ResourceChannelCert, Field: "channel"}, Result: res[CertChannelRevokeResult]()},
	OpCertRemoteCLIList:   {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceRemoteCLICert}, Result: res[ChannelCertsResult]()},
	OpCertRemoteCLIIssue:  {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[CertRemoteIssueParams](), Resource: Target{Kind: ResourceRemoteCLICert, Field: "name"}, Result: res[CertRemoteIssueResult]()},
	OpCertRemoteCLIRevoke: {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[CertRemoteRevokeParams](), Resource: Target{Kind: ResourceRemoteCLICert, Field: "name"}, Result: res[OpResult]()},
	OpCertImport:          {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[CertImportParams](), Sensitive: true, Resource: Target{Kind: ResourceCert, Field: "name"}, Result: res[CertResult]()},
	OpCertList:            {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceCert}, Result: res[CertListResult]()},
	OpCertShow:            {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[NameParams](), Resource: Target{Kind: ResourceCert, Field: "name"}, Result: res[SiteCert]()},
	OpCertDelete:          {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[NameParams](), Resource: Target{Kind: ResourceCert, Field: "name"}, Result: res[OpResult]()},
	OpCertRenew:           {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[NameParams](), Resource: Target{Kind: ResourceCert, Field: "name"}, Result: res[CertResult]()},
	OpCertACME:            {Plane: PlaneControl, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[CertACMEParams](), Resource: Target{Kind: ResourceCert, Field: "name"}, Result: res[CertResult]()},

	OpNodeHubStatus:              {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceNode}, Result: res[NodeHubStatusResult]()},
	OpNodeHubEnable:              {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NodeHubEnableParams](), Resource: Target{Kind: ResourceNode}, Result: res[NodeHubStatusResult]()},
	OpNodeHubDisable:             {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[Empty](), Resource: Target{Kind: ResourceNode}, Result: res[NodeHubStatusResult]()},
	OpNodeTokenCreate:            {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NodeTokenCreateParams](), Resource: Target{Kind: ResourceNode}, Result: res[NodeTokenCreateResult]()},
	OpNodeTokenList:              {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceNode}, Result: res[NodeTokenListResult]()},
	OpNodeTokenRevoke:            {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NodeTokenRevokeParams](), Resource: Target{Kind: ResourceNode, Field: "id"}, Result: res[OpResult]()},
	OpNodeJoin:                   {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NodeJoinParams](), Sensitive: true, Resource: Target{Kind: ResourceNode}, Result: res[NodeJoinResult]()},
	OpNodeLeave:                  {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NodeLeaveParams](), Resource: Target{Kind: ResourceNode}, Result: res[OpResult]()},
	OpNodeList:                   {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceNode}, Result: res[NodeListResult]()},
	OpNodeShow:                   {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[NodeShowParams](), Resource: Target{Kind: ResourceNode, Field: "id"}, Result: res[NodeShowResult]()},
	OpNodeRename:                 {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NodeRenameParams](), Resource: Target{Kind: ResourceNode, Field: "id"}, Result: res[OpResult]()},
	OpNodeLabelsSet:              {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NodeLabelsSetParams](), Resource: Target{Kind: ResourceNode, Field: "id"}, Result: res[OpResult]()},
	OpNodeRevoke:                 {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NodeRevokeParams](), Resource: Target{Kind: ResourceNode, Field: "id"}, Result: res[OpResult]()},
	OpNodeHeartbeat:              {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NodeHeartbeatParams](), Resource: Target{Kind: ResourceNode, Field: "node_id"}, Result: res[NodeHeartbeatResult]()},
	OpNodeInventoryReport:        {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NodeInventoryReportParams](), Resource: Target{Kind: ResourceNode, Field: "node_id"}, Result: res[OpResult]()},
	OpNodeHostCapabilitiesReport: {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NodeHostCapabilitiesReportParams](), Resource: Target{Kind: ResourceNode, Field: "node_id"}, Result: res[OpResult]()},
	OpNodeDesiredSubmit:          {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NodeDesiredSubmitParams](), Resource: Target{Kind: ResourceNode, Field: "node_id"}, Result: res[NodeDesiredSubmitResult]()},
	OpNodeDesiredGet:             {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[NodeDesiredGetParams](), Resource: Target{Kind: ResourceNode, Field: "node_id"}, Result: res[NodeDesiredGetResult]()},
	OpNodeDesiredAck:             {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NodeDesiredAckParams](), Resource: Target{Kind: ResourceNode, Field: "node_id"}, Result: res[OpResult]()},
	OpNodeSyncCreate:             {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NodeSyncCreateParams](), Resource: Target{Kind: ResourceNode}, Result: res[NodeSyncCreateResult]()},
	OpNodeSyncShow:               {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[NodeSyncShowParams](), Resource: Target{Kind: ResourceNode, Field: "id"}, Result: res[NodeSyncJob]()},
	OpNodeSyncList:               {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceNode}, Result: res[NodeSyncListResult]()},
	OpNodeSyncCancel:             {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NodeSyncCancelParams](), Resource: Target{Kind: ResourceNode, Field: "id"}, Result: res[OpResult]()},
	OpNodeRestoreCreate:          {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NodeRestoreCreateParams](), Resource: Target{Kind: ResourceNode}, Result: res[NodeRestoreCreateResult]()},
	OpNodeRestoreShow:            {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[NodeRestoreShowParams](), Resource: Target{Kind: ResourceNode, Field: "id"}, Result: res[NodeRestoreJob]()},
	OpNodeRestoreList:            {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceNode}, Result: res[NodeRestoreListResult]()},
	OpNodeRestoreCancel:          {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NodeRestoreCancelParams](), Resource: Target{Kind: ResourceNode, Field: "id"}, Result: res[OpResult]()},
	OpNodeWorkReport:             {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NodeWorkReportParams](), Resource: Target{Kind: ResourceNode, Field: "node_id"}, Result: res[OpResult]()},
	OpNodeNotifyReport:           {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NodeNotifyReportParams](), Resource: Target{Kind: ResourceNode, Field: "node_id"}, Result: res[NodeNotifyReportResult]()},
	OpNodeBackupGrant:            {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[NodeBackupGrantParams](), Resource: Target{Kind: ResourceNode, Field: "node_id"}, Sensitive: true, Result: res[NodeBackupGrantResult]()},
	OpNodeBackupReport:           {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NodeBackupReportParams](), Resource: Target{Kind: ResourceNode, Field: "node_id"}, Result: res[OpResult]()},
	OpNodeEnroll:                 {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NodeEnrollParams](), Sensitive: true, Resource: Target{Kind: ResourceNode}, Result: res[NodeEnrollResult]()},
	OpNodeDescribe:               {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[NodeDescribeParams](), Result: res[NodeDescribed]()},

	OpAptInstall:  {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[AptInstallParams](), Confirm: ConfirmStandard, Resource: Target{Kind: ResourceSystem}, Result: res[OpResult]()},
	OpPlanQuery:   {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[PlanQueryParams](), Resource: Target{Kind: ResourceSystem}, Result: res[PlanStatus]()},
	OpPlanApply:   {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectWrite, New: p[Plan](), Sensitive: true, Resource: Target{Kind: ResourceSystem}, Result: res[PlanStatus]()},
	OpStateTarget: {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[DescribeParams](), Resource: Target{Kind: ResourceSystem}, Result: res[Described]()},

	OpAuditExecList:   {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[AuditQuery](), Resource: Target{Kind: ResourceSystem}, Result: res[AuditExecListResult]()},
	OpAuditExecVerify: {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSystem}, Result: res[AuditVerifyResult]()},
	OpAuditExecFlush:  {Plane: PlaneHost, Locality: LocalityNodeLocal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSystem}, Result: res[OpResult]()},

	OpAccessShow:            {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSystem}, Result: res[AccessResult]()},
	OpAccessRoleCreate:      {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[AccessRoleParams](), Resource: Target{Kind: ResourceSystem}, Result: res[AccessRoleVersionResult]()},
	OpAccessRoleDelete:      {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[NameParams](), Resource: Target{Kind: ResourceSystem}, Result: res[OpResult]()},
	OpAccessRoleShow:        {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[NameParams](), Resource: Target{Kind: ResourceSystem}, Result: res[AccessRoleResult]()},
	OpAccessRoleHistory:     {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[NameParams](), Resource: Target{Kind: ResourceSystem}, Result: res[AccessRoleHistoryResult]()},
	OpAccessRoleEdit:        {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[AccessRoleEditParams](), Resource: Target{Kind: ResourceSystem}, Result: res[AccessRoleVersionResult]()},
	OpAccessRoleReset:       {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[AccessRoleResetParams](), Resource: Target{Kind: ResourceSystem}, Result: res[AccessRoleVersionResult]()},
	OpAccessRoleRollback:    {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[AccessRoleRollbackParams](), Resource: Target{Kind: ResourceSystem}, Result: res[AccessRoleVersionResult]()},
	OpAccessExplain:         {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[AccessExplainParams](), Resource: Target{Kind: ResourceAccount, Field: "account"}, Result: res[AccessExplainResult]()},
	OpAccessGrantCreate:     {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[AccessGrantCreateParams](), Resource: Target{Kind: ResourceSystem}, Result: res[AccessGrantResult]()},
	OpAccessGrantList:       {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[AccessGrantListParams](), Resource: Target{Kind: ResourceSystem}, Result: res[AccessGrantListResult]()},
	OpAccessGrantRevoke:     {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[AccessGrantRevokeParams](), Resource: Target{Kind: ResourceSystem}, Result: res[AccessGrantResult]()},
	OpAccessCapabilities:    {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[CapabilitiesParams](), Result: res[CapabilitiesResult]()},
	OpAccessCheck:           {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[AccessCheckParams](), Result: res[AccessCheckResult]()},
	OpAccessTemplateShow:    {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSystem}, Result: res[AccessTemplateResult]()},
	OpAccessTemplateDismiss: {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectWrite, New: p[AccessTemplateDismissParams](), Resource: Target{Kind: ResourceSystem}, Result: res[OpResult]()},
	OpAuditAuthzList:        {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[AuditQuery](), Resource: Target{Kind: ResourceSystem}, Result: res[AuditAuthzListResult]()},
	OpAuditAuthzVerify:      {Plane: PlaneControl, Locality: LocalityHubGlobal, Effect: EffectRead, New: p[Empty](), Resource: Target{Kind: ResourceSystem}, Result: res[AuditVerifyResult]()},
})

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
	User string `json:"host_user"`
}

// EventsFetchParams: events after Since (at most Limit, default 500);
// WaitMs > 0 waits up to that long (at most 25 s) for a first event.
type EventsFetchParams struct {
	Since  int64 `json:"since"`
	Limit  int   `json:"limit"`
	WaitMs int   `json:"wait_ms"`
}

// EventsAckParams: the events through Through are saved by the control service.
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
	Name string `json:"name"`
	// Home and Group place the service directory in a managed service
	// root: <root>/<home>/[<group>/]<name>. Only a service with a
	// directory has them (managed services, adopted units).
	Home        string       `json:"home,omitempty"`
	Group       string       `json:"group,omitempty"`
	Description string       `json:"description"`
	Runtime     RuntimeSpec  `json:"runtime"`
	ListenPorts []int        `json:"listen_ports"` // runtime contract; reconcile+monitor read independently
	Desired     DesiredState `json:"desired"`
	DependsOn   []string     `json:"depends_on"` // a note: stored and shown, never enforced
}

// RuntimeSpec is the runtime part of a contract: exactly the branch of
// Kind is set.
type RuntimeSpec struct {
	Kind    string       `json:"kind"` // systemd|docker|kube
	Systemd *SystemdSpec `json:"systemd,omitempty"`
	Docker  *DockerSpec  `json:"docker,omitempty"`
	Kube    *KubeSpec    `json:"kube,omitempty"`
}

// KubeSpec is the Kubernetes workload a service is: its namespace, kind
// (deployment|statefulset|daemonset) and name, its UID (its identity: the
// one it had when adopted) and the replicas a start restores (a
// Deployment's or StatefulSet's; scale changes it, 0 for a DaemonSet).
type KubeSpec struct {
	Namespace string `json:"namespace"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	UID       string `json:"uid"`
	Replicas  int    `json:"replicas"`
}

// DockerSpec is the container a service is: its name, its ID (its
// identity: the one it had when recorded, or that a managed service's
// install created; "" while there is none) and its restart policy
// (drift when the engine's differs). A managed service also declares
// the container its install creates: image, command, environment, user,
// published ports and mounts (a bind's source is relative to the service
// directory).
type DockerSpec struct {
	Container string `json:"container"`
	ID        string `json:"id"`
	// Project, set alone, makes the service a compose project (its
	// containers carry the project's label; registered or adopted only).
	Project string            `json:"project,omitempty"`
	Restart string            `json:"restart"`
	Image   string            `json:"image,omitempty"`
	Command []string          `json:"command,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
	User    string            `json:"user,omitempty"`
	Ports   []DockerPortSpec  `json:"ports,omitempty"`
	Mounts  []DockerMountSpec `json:"mounts,omitempty"`
}

// DockerPortSpec publishes a container port on the host (HostIP "" = all
// addresses; Proto tcp or udp).
type DockerPortSpec struct {
	Container int    `json:"container"`
	Host      int    `json:"host"`
	Proto     string `json:"proto"`
	HostIP    string `json:"host_ip,omitempty"`
}

// DockerMountSpec mounts a bind (Source relative to the service
// directory) or a named volume (Source the volume) at Target.
type DockerMountSpec struct {
	Type     string `json:"type"` // bind|volume
	Source   string `json:"source"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only,omitempty"`
}

// ServiceExportResult is a managed container as a docker run command
// and a compose file (YAML text), for reading only.
type ServiceExportResult struct {
	Run     string `json:"run"`
	Compose string `json:"compose"`
}

// SystemdSpec is how a systemd service runs: its identity, command, unit
// settings and credentials.
type SystemdSpec struct {
	Run         RunIdentity         `json:"run"`
	Exec        ServiceExec         `json:"exec"`
	Unit        ServiceUnit         `json:"unit"`
	Credentials []ServiceCredential `json:"credentials"`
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

// ServiceMonitorConfig is initial/updated behavior-monitor settings
// (not the runtime contract). Ports belong on ServiceSpec.ListenPorts.
type ServiceMonitorConfig struct {
	Enabled      *bool                `json:"enabled,omitempty"`
	Paths        []string             `json:"paths"`
	ExternalDeps []string             `json:"external_deps"`
	Collect      ServiceCollectConfig `json:"collect"`
	Alerts       []MonitorAlertRule   `json:"alerts"`
}

// ServiceCollectConfig is a service's time-series collection: whether
// it is collected, every how many seconds (0 = the setting
// monitor.collect.default_interval_seconds; never faster than
// monitor.collect.min_interval_seconds), which metrics (none = the
// defaults; service.monitor.catalog lists them) and how many days
// points are kept (0 = monitor.collect.retention_days).
type ServiceCollectConfig struct {
	Enabled         bool     `json:"enabled"`
	IntervalSeconds int      `json:"interval_seconds,omitempty"`
	Metrics         []string `json:"metrics"`
	RetentionDays   int      `json:"retention_days,omitempty"`
}

// MonitorAlertRule is a threshold rule on one of a service's collected
// metrics: a gauge fires when it is Op (> or <) Threshold for ForSeconds
// (0 = the newest point), a counter when its increase over the window is.
type MonitorAlertRule struct {
	Metric     string  `json:"metric"`
	Op         string  `json:"op"`
	Threshold  float64 `json:"threshold"`
	ForSeconds int     `json:"for_seconds,omitempty"`
}

// ServiceCreateParams creates a managed service from a contract.
type ServiceCreateParams struct {
	ServiceSpec
	Monitor ServiceMonitorConfig `json:"monitor"` // initial monitor config; omitted fields use kind defaults
}

// ServiceUpdateParams replaces the contract of a managed or adopted
// service. Revision, when set, must be the current one (CAS).
type ServiceUpdateParams struct {
	Spec     ServiceSpec           `json:"spec"`
	Monitor  *ServiceMonitorConfig `json:"monitor,omitempty"`
	Revision int64                 `json:"revision"`
}

// ServiceLogsParams asks for a service's logs: those after Cursor (a
// follow, from the cursor of the last answer), else those since Since
// (unix seconds), else the last Tail lines (default 100).
type ServiceLogsParams struct {
	Name   string `json:"name"`
	Tail   int    `json:"tail"`
	Since  int64  `json:"since"`
	Cursor string `json:"cursor"`
}

// ServiceAdoptParams adopts an existing object as a service: an
// external unit under a created managed service (source unit); a
// container under a new service, or under the docker service of its name
// again after it was recreated (source container; Ref names it by
// name); a live process (source process; Process names it, Env the
// environment variables to keep) handed over to a new managed systemd
// service, or to a created, not yet installed one; a Kubernetes workload
// (source workload; Ref names it by namespace, kind and name) under a new
// service, or again under its service after it was created anew (its UID
// changed); one a GitOps tool keeps converged can only be registered. A
// dry run answers the contract the adoption would record and its preview digest; the real
// run must carry that digest as Preview (the object has not changed
// since it was shown).
type ServiceAdoptParams struct {
	Source  string      `json:"source"` // unit|container|compose|process|workload
	Ref     RuntimeRef  `json:"ref"`
	Process *ProcessRef `json:"process,omitempty"`
	Env     []string    `json:"env,omitempty"`
	Name    string      `json:"name"`
	// Home and Group place a process handed over to a new service
	// (source process; "" = the builtin service root, no group).
	Home    string `json:"home,omitempty"`
	Group   string `json:"group,omitempty"`
	DryRun  bool   `json:"dry_run,omitempty"`
	Preview string `json:"preview"`
}

// ServiceAdoptResult is the contract an adoption records (or, in a dry
// run, would record) and its preview digest; for a process also the
// process (with its start time, which the real run sends back), the unit
// the handover installs and what the handover does.
type ServiceAdoptResult struct {
	OpID    string      `json:"op_id,omitempty"`
	Text    Text        `json:"text"`
	Preview string      `json:"preview"`
	Spec    ServiceSpec `json:"spec"`
	// Steps are the plan's steps in order (their intents: what the
	// adoption does on the machine, for display).
	Steps   []Intent         `json:"steps"`
	Process *ProcessSnapshot `json:"process,omitempty"`
	// Unit is the unit the adoption writes. Neither it nor Spec carries an
	// environment value: each is RedactedValue (the host agent reads the
	// values from the process when the adoption is sent).
	Unit  string `json:"unit,omitempty"`
	Notes []Text `json:"notes,omitempty"`
}

// RedactedValue stands for an environment value an answer leaves out.
const RedactedValue = "<redacted>"

type ServiceRegisterParams struct {
	Name         string      `json:"name"`
	Ref          RuntimeRef  `json:"ref"`
	Run          RunIdentity `json:"run"` // optional; checked by reconcile when set
	Ports        []int       `json:"ports"`
	Paths        []string    `json:"paths"`
	ExternalDeps []string    `json:"external_deps"`
	Note         string      `json:"note"`
}

// DesiredState is the declared runtime state of a service.
type DesiredState struct {
	State   string `json:"state"`   // running|stopped
	Enabled *bool  `json:"enabled"` // null = not checked (registrations; a container has none)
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

// The actions of a discovery sync step.
const (
	SyncRegister = "register" // register the object as a new automatic service
	SyncRefresh  = "refresh"  // follow the object's new container ID and anchors
	SyncCollect  = "collect"  // delete the automatic service whose object is gone
)

// ServiceDiscoverySyncParams is one step of discovery's plan: Action on
// Service for Object (compose/<project> or container/<name>); a refresh
// or collection carries the record's revision the plan was made from.
type ServiceDiscoverySyncParams struct {
	Action   string `json:"action"`
	Service  string `json:"service"`
	Object   string `json:"object"`
	Revision int64  `json:"revision,omitempty"`
}

// ServiceRedeliverParams names the queued re-delivery.
type ServiceRedeliverParams struct {
	Service string `json:"service"`
	Secret  string `json:"secret"`
}

type GrantRunAsParams struct {
	Name   string `json:"name"`
	User   string `json:"user"`
	Group  string `json:"group"`
	Reason string `json:"reason"`
}

type GrantSandboxParams struct {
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
	User  string `json:"host_user"`
}

type SSHKeyListParams struct {
	User string `json:"host_user"`
}

type SSHKeyAddParams struct {
	User      string `json:"host_user"`
	PublicKey string `json:"public_key"`
	Name      string `json:"name"`
}

type SSHKeyRefParams struct {
	User        string `json:"host_user"`
	Fingerprint string `json:"fingerprint"`
}

type SSHKeyRotateParams struct {
	User           string `json:"host_user"`
	OldFingerprint string `json:"old_fingerprint"`
	PublicKey      string `json:"public_key"`
}

type SSHKeyGenerateParams struct {
	User string `json:"host_user"`
	Name string `json:"name"`
}

type SshdSetParams struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type AptInstallParams struct {
	Package string `json:"package"`
}

// DecisionRecord is one record of the authorization audit: an intent
// (who asked for what on which channel, the decision and its rule) or
// the result that follows it (outcome, code and, for a change the
// host agent executed through plan.apply, the seq of its exec_log entry).
type DecisionRecord struct {
	Seq           int64    `json:"seq"`
	TS            int64    `json:"ts"`
	Phase         string   `json:"phase"`
	RequestID     string   `json:"request_id"`
	Account       string   `json:"account"`
	Via           string   `json:"via"`
	Op            string   `json:"op"`
	Target        string   `json:"target"`
	Request       string   `json:"request_sha256"`
	Body          string   `json:"body"`
	Decision      string   `json:"decision"`
	Rule          string   `json:"rule"`
	ReasonCode    string   `json:"reason_code"`
	Detail        string   `json:"detail"`
	Roles         []string `json:"roles"`
	AuthzRevision int64    `json:"authz_revision"`
	Outcome       string   `json:"outcome"`
	Code          string   `json:"code"`
	ExecSeq       int64    `json:"exec_seq"`
	PrevHash      string   `json:"prev_hash"`
	Hash          string   `json:"hash"`
}

// AccessRoleParams creates a custom role; its rules are version 1.
type AccessRoleParams struct {
	Name  string     `json:"name"`
	Note  string     `json:"note"`
	Rules []RoleRule `json:"rules"`
}

// Expr is a strictly typed condition operand: exactly one of ref, str, int,
// or bool is set.
type Expr struct {
	Ref  string  `json:"ref,omitempty"`
	Str  *string `json:"str,omitempty"`
	Int  *int64  `json:"int,omitempty"`
	Bool *bool   `json:"bool,omitempty"`
}

// Cond is one node of a finite, strictly typed condition tree on a rule.
type Cond struct {
	All        []Cond `json:"all,omitempty"`
	Any        []Cond `json:"any,omitempty"`
	Not        *Cond  `json:"not,omitempty"`
	Eq         *Cmp   `json:"eq,omitempty"`
	Ne         *Cmp   `json:"ne,omitempty"`
	Prefix     *Cmp   `json:"prefix,omitempty"`
	In         *InCmp `json:"in,omitempty"`
	Lt         *Cmp   `json:"lt,omitempty"`
	Gt         *Cmp   `json:"gt,omitempty"`
	Le         *Cmp   `json:"le,omitempty"`
	Ge         *Cmp   `json:"ge,omitempty"`
	Exists     string `json:"exists,omitempty"`
	Contains   *Cmp   `json:"contains,omitempty"`
	Intersects *InCmp `json:"intersects,omitempty"`
}

// Cmp compares two typed expressions.
type Cmp struct {
	Left  Expr `json:"left"`
	Right Expr `json:"right"`
}

// InCmp checks scalar membership (in) or set intersection (intersects).
type InCmp struct {
	Left  Expr     `json:"left"`
	Right []string `json:"right"`
}

// RoleRule is one allow or deny rule using the unified typed condition tree.
type RoleRule struct {
	Effect string   `json:"effect"`
	Ops    []string `json:"ops"`
	When   []Cond   `json:"when,omitempty"`
	// Fields is the explicit result-field projection; required on the wire.
	Fields FieldSet `json:"fields"`
}

// AccessGrantCreateParams writes a role, direct, or temporary grant.
// Role grants set Source="role" and Role; temporary grants must carry NotAfter.
type AccessGrantCreateParams struct {
	Account   string     `json:"account"`
	Source    string     `json:"source"`
	Role      string     `json:"role,omitempty"`
	Rules     []RoleRule `json:"rules,omitempty"`
	NotBefore int64      `json:"not_before,omitempty"`
	NotAfter  int64      `json:"not_after,omitempty"`
	DryRun    bool       `json:"dry_run,omitempty"`
}

func (p *AccessGrantCreateParams) Dry() bool { return p.DryRun }

// AccessGrantListParams lists grants, optionally of one account.
type AccessGrantListParams struct {
	Account string `json:"account,omitempty"`
}

// AccessGrantRevokeParams deletes one grant by id, when it is still the
// grant the caller saw.
type AccessGrantRevokeParams struct {
	ID     string `json:"id"`
	DryRun bool   `json:"dry_run,omitempty"`
}

func (p *AccessGrantRevokeParams) Dry() bool { return p.DryRun }

// AccessGrant is one stored grant.
type AccessGrant struct {
	ID        string     `json:"id"`
	Account   string     `json:"account"`
	Source    string     `json:"source"`
	Role      string     `json:"role,omitempty"`
	Rules     []RoleRule `json:"rules,omitempty"`
	NotBefore int64      `json:"not_before,omitempty"`
	NotAfter  int64      `json:"not_after,omitempty"`
	CreatedBy string     `json:"created_by"`
	CreatedAt int64      `json:"created_at"`
}

// AccessGrantResult answers grant create and revoke.
type AccessGrantResult struct {
	Grant  AccessGrant `json:"grant"`
	DryRun bool        `json:"dry_run,omitempty"`
}

// AccessGrantListResult answers access.grant.list.
type AccessGrantListResult struct {
	Grants []AccessGrant `json:"grants"`
}

// AccessRoleEditParams replaces a role's rules with a new version, when
// the version in effect is still ExpectVersion.
type AccessRoleEditParams struct {
	Name          string     `json:"name"`
	ExpectVersion int64      `json:"expect_version"`
	Rules         []RoleRule `json:"rules"`
	DryRun        bool       `json:"dry_run,omitempty"`
}

// DryRunner is the params of a write that can be previewed: with
// dry_run it computes its change, writes nothing and is audited with
// outcome dry-run.
type DryRunner interface{ Dry() bool }

func (p *AccessRoleEditParams) Dry() bool     { return p.DryRun }
func (p *AccessRoleResetParams) Dry() bool    { return p.DryRun }
func (p *AccessRoleRollbackParams) Dry() bool { return p.DryRun }
func (p *ServiceAdoptParams) Dry() bool       { return p.DryRun }

// AccessRoleResetParams publishes the managed template of the built-in
// role member as its new version.
type AccessRoleResetParams struct {
	Name          string `json:"name"`
	ExpectVersion int64  `json:"expect_version"`
	DryRun        bool   `json:"dry_run,omitempty"`
}

// AccessRoleRollbackParams publishes a copy of version To as the role's
// new version.
type AccessRoleRollbackParams struct {
	Name          string `json:"name"`
	To            int64  `json:"to"`
	ExpectVersion int64  `json:"expect_version"`
	DryRun        bool   `json:"dry_run,omitempty"`
}

// AccessExplainParams asks how policy decides op for an account (another
// account, admin only; empty = the caller) on a resource (a service,
// account or key owner name, depending on the op). Node is the node the
// request would run on.
type AccessExplainParams struct {
	Account  string          `json:"account"`
	Op       string          `json:"op"`
	Resource string          `json:"resource"`
	NodeID   string          `json:"node_id,omitempty"`
	Params   json.RawMessage `json:"params,omitempty"`
}

// ---- results ----

type WhoamiResult struct {
	UID     uint32   `json:"uid"`
	Account string   `json:"account"` // account name (root, ctl-service)
	Roles   []string `json:"roles"`
	Host    string   `json:"host,omitempty"` // bound host account
	Unread  int64    `json:"unread"`         // unread notifications
	// Delegate is the account that acted for User ("" = direct); Via is
	// the channel the request named.
	Delegate string `json:"delegate,omitempty"`
	Via      string `json:"via,omitempty"`
}

type HealthResult struct {
	Operations     int64  `json:"operations"`
	Failed         int64  `json:"failed"`
	RollbackFailed int64  `json:"rollback_failed,omitempty"`
	Unfinished     int64  `json:"unfinished"`
	AuditRecords   int64  `json:"audit_records"`
	AuditChain     string `json:"audit_chain"`
}

type ServiceInfo struct {
	Name   string `json:"name"`
	Home   string `json:"home,omitempty"`
	Group  string `json:"group,omitempty"`
	Origin string `json:"origin"`
	// Auto is set on a registration discovery made (it may also remove
	// it when the object goes); Pinned on a service an admin took over
	// (discovery never removes it).
	Auto      bool       `json:"auto,omitempty"`
	Pinned    bool       `json:"pinned,omitempty"`
	Runtime   string     `json:"runtime"`
	Ref       RuntimeRef `json:"ref"`
	Installed bool       `json:"installed"`
	Revision  int64      `json:"revision"`
	// ChangedAt is the service's last change (unix seconds): its record
	// (create, update, install, desired state, ...) or the runtime phase
	// the reconcile pass last saw change, whichever is later.
	ChangedAt  int64  `json:"changed_at"`
	RunAs      string `json:"run_as"`
	Privileged bool   `json:"privileged"`
	// Phase, Reason, Native and Capabilities are the live observation
	// (absent when the host agent could not be asked); Capabilities fold in
	// the record: a registration, or a managed service not installed, has
	// no lifecycle operation (the reason is the refusal the operation
	// answers).
	Phase          string         `json:"phase,omitempty"`
	Reason         Text           `json:"reason,omitempty"`
	Native         *ServiceNative `json:"native,omitempty"`
	Capabilities   *Capabilities  `json:"capabilities,omitempty"`
	Desired        *DesiredState  `json:"desired,omitempty"`
	Ports          []int          `json:"ports,omitempty"`
	ListeningPorts []int          `json:"listening_ports,omitempty"`
	DependsOn      []string       `json:"depends_on,omitempty"`
	Target         string         `json:"target,omitempty"`
	Note           string         `json:"note,omitempty"`
}

// ServiceShowResult is a service's contract, facts and live summary.
type ServiceShowResult struct {
	ID      string               `json:"id"`
	Info    ServiceInfo          `json:"info"`
	Spec    ServiceSpec          `json:"spec"`
	Monitor ServiceMonitorConfig `json:"monitor"`
	Plain   bool                 `json:"plain"`
	Grants  []string             `json:"grants"`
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
	Blocked  Text   `json:"blocked,omitempty"`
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

// SecretSetParams creates (secret.set) or rotates (secret.rotate) a
// secret. Value is base64 on the wire and never leaves the host agent.
type SecretSetParams struct {
	Name  string `json:"name" audit:"keep"`
	Value []byte `json:"value" audit:"drop"`
	Note  string `json:"note,omitempty" audit:"keep"`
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
	Text    Text         `json:"text"`
}

type ServiceListResult struct {
	Services []ServiceInfo `json:"services"`
}

type StatusResult struct {
	Services []ServiceInfo `json:"services"`
	Ports    []int         `json:"listening_ports"`
}

type OpResult struct {
	OpID   string `json:"op_id"`
	Text   Text   `json:"text"`
	Detail any    `json:"detail,omitempty"`
}

// LogsResult is one chunk of logs: the lines, the cursor to follow from
// and whether a size limit cut the chunk.
type LogsResult struct {
	Lines  []LogLine `json:"lines"`
	Cursor string    `json:"cursor"`
	Cut    bool      `json:"cut"`
}

// LogLine is one log line, redacted, and when it was written (unix
// seconds).
type LogLine struct {
	At   int64  `json:"at"`
	Text string `json:"text"`
}

// Sample is a resource sample: cumulative CPU nanoseconds, memory in use
// and its limit (0 = none), tasks, bytes read and written, network bytes
// received and sent, and when it was taken (unix seconds). A counter the
// runtime does not keep is -1. CPURate is the CPU in use now in
// nanocores, from a runtime that reports a rate instead of a counter
// (Kubernetes' metrics API; -1 = not reported).
type Sample struct {
	CPUNanos int64 `json:"cpu_ns"`
	MemBytes int64 `json:"mem_bytes"`
	MemLimit int64 `json:"mem_limit"`
	Pids     int64 `json:"pids"`
	IORead   int64 `json:"io_read"`
	IOWrite  int64 `json:"io_write"`
	NetRx    int64 `json:"net_rx"`
	NetTx    int64 `json:"net_tx"`
	CPURate  int64 `json:"cpu_rate"`
	At       int64 `json:"at"`
}

// CandidatesResult lists the objects a service could adopt, and per
// runtime whether it was listed (a runtime not ready lists nothing: none
// of its objects can be judged gone).
type CandidatesResult struct {
	Candidates []Candidate        `json:"candidates"`
	Runtimes   []CandidateRuntime `json:"runtimes"`
}

// CandidateRuntime is whether one runtime's objects were listed.
type CandidateRuntime struct {
	Kind   string `json:"kind"`
	Listed bool   `json:"listed"`
	Error  Text   `json:"error,omitempty"`
}

// DockerCandidate is a container's or compose project's metadata (never
// an environment): its compose project and where it was brought up
// from, image, state, restart policy, whether it is a one-off or removes
// itself, when it was created (unix seconds), the labels discovery reads
// (a fixed list of keys), a project's members and the bind sources.
type DockerCandidate struct {
	Project     string            `json:"project,omitempty"`
	WorkingDir  string            `json:"working_dir,omitempty"`
	ConfigFiles []string          `json:"config_files"`
	Image       string            `json:"image,omitempty"`
	Status      string            `json:"status"`
	ExitCode    int               `json:"exit_code"`
	Restart     string            `json:"restart,omitempty"`
	AutoRemove  bool              `json:"auto_remove,omitempty"`
	Oneoff      bool              `json:"oneoff,omitempty"`
	Created     int64             `json:"created"`
	Labels      map[string]string `json:"labels"`
	Members     []DockerMember    `json:"members,omitempty"`
	Binds       []string          `json:"binds"`
}

// DockerMember is one container of a compose project.
type DockerMember struct {
	Name      string `json:"name"`
	ID        string `json:"id"`
	Component string `json:"component"`
	Status    string `json:"status"`
	ExitCode  int    `json:"exit_code"`
	Restart   string `json:"restart,omitempty"`
}

// Candidate is an object of a runtime; Blocked says why it cannot be
// adopted ("" = it can).
type Candidate struct {
	Source  string           `json:"source"` // unit|container|compose|process|workload
	Ref     RuntimeRef       `json:"ref"`    // empty for a process
	Process *ProcessSnapshot `json:"process,omitempty"`
	Summary Text             `json:"summary"`
	Blocked Text             `json:"blocked,omitempty"`
	// Observed says why the object can only be registered (observed): a
	// GitOps tool keeps it converged and would undo airctl's writes.
	Observed Text `json:"observed,omitempty"`
	// Docker is a container's or compose project's metadata.
	Docker *DockerCandidate `json:"docker,omitempty"`
	// Service is the service that claims the object ("" = none; the
	// control service fills it).
	Service string `json:"service,omitempty"`
}

type UnitTextResult struct {
	Unit string `json:"unit"`
	Text string `json:"text"`
}

type Event struct {
	Seq int64 `json:"seq"`
	TS  int64 `json:"ts"`
	// Source is where the event came from in the control service's
	// merged stream: "agent" (the host agent's machine events) or
	// "control" (the control service's business events).
	Source  string `json:"source,omitempty"`
	Kind    string `json:"kind"`
	Subject string `json:"subject"`
	Data    string `json:"data"`
}

type UserInfo struct {
	Name         string       `json:"name"`
	UID          uint32       `json:"uid"`
	Kind         string       `json:"kind"`
	Manageable   bool         `json:"manageable"`
	Login        bool         `json:"login"`
	Shell        string       `json:"shell"`
	Disabled     bool         `json:"disabled"`
	HasSudo      bool         `json:"has_sudo"`
	CanShell     bool         `json:"can_shell"`
	CanSudo      bool         `json:"can_sudo"`
	CanKeys      bool         `json:"can_keys"`
	CanJoinGroup bool         `json:"can_join_group"`
	Deny         string       `json:"deny,omitempty"`
	SudoDeny     string       `json:"sudo_deny,omitempty"`
	KeysDeny     string       `json:"keys_deny,omitempty"`
	Groups       []string     `json:"groups"`
	Keys         []SSHKeyInfo `json:"keys,omitempty"`
}

type GroupInfo struct {
	Name       string   `json:"name"`
	GID        uint32   `json:"gid"`
	Manageable bool     `json:"manageable"`
	Members    []string `json:"members"`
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

// StateObjectParams names a runtime object (a container by name and
// ID).
type StateObjectParams struct {
	Ref RuntimeRef `json:"ref"`
}

// StateObjectResult is one look at a runtime object: its phase, the
// runtime's native view and what can be done with it now (as in
// ServiceObservation).
type StateObjectResult struct {
	Phase        string        `json:"phase"`
	Reason       Text          `json:"reason,omitempty"`
	Present      bool          `json:"present"`
	Replaced     string        `json:"replaced,omitempty"`
	Native       ServiceNative `json:"native"`
	Capabilities Capabilities  `json:"capabilities"`
}

// ProcessRef names one live process: its PID and its start time (clock
// ticks after boot), which tells it from a later process with the same
// PID.
type ProcessRef struct {
	PID   uint32 `json:"pid"`
	Start uint64 `json:"start"`
}

// StateProcessParams names a process (Start 0: whichever has the PID
// now) and the environment variables whose values to read.
type StateProcessParams struct {
	Process ProcessRef `json:"process"`
	Env     []string   `json:"env,omitempty"`
}

// ProcessSnapshot is a live process as an adoption would take it over:
// who runs it, how it was started, its descendants (stopped with it),
// the ports its tree listens on, where its output goes, the names of its
// environment and, only from state.process, the values of the variables
// asked for. Blocked says why it cannot be adopted ("" = it can).
type ProcessSnapshot struct {
	Process  ProcessRef        `json:"process"`
	User     string            `json:"user"`
	Group    string            `json:"group"`
	UID      uint32            `json:"uid"`
	GID      uint32            `json:"gid"`
	Exe      string            `json:"exe"`
	Argv     []string          `json:"argv"`
	Cwd      string            `json:"cwd"`
	AgeSec   int64             `json:"age_sec"`
	Tree     []uint32          `json:"tree"`
	Ports    []int             `json:"ports"`
	Stdout   string            `json:"stdout"`
	Stderr   string            `json:"stderr"`
	EnvNames []string          `json:"env_names"`
	Env      map[string]string `json:"env,omitempty"`
	// Cgroup is the process's unified cgroup path (which unit, scope or
	// container slice it runs in).
	Cgroup  string `json:"cgroup"`
	Blocked Text   `json:"blocked,omitempty"`
}

// StateUnitsParams names the units to read.
type StateUnitsParams struct {
	Units []string `json:"units,omitempty"`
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

// StateLogsParams asks for a registered service's logs (as
// ServiceLogsParams; Tail at most 2000).
type StateLogsParams struct {
	Service string `json:"service"`
	Tail    int    `json:"tail"`
	Since   int64  `json:"since"`
	Cursor  string `json:"cursor"`
}

// StateStatsParams names the registered service to sample.
type StateStatsParams struct {
	Service string `json:"service"`
}

// MaxCollect bounds the services of one state.collect.
const MaxCollect = 256

// StateCollectParams names the registered services to read (at most
// MaxCollect); Sample asks for their resource samples too.
type StateCollectParams struct {
	Services []string `json:"services"`
	Sample   bool     `json:"sample,omitempty"`
}

// StateCollectResult answers state.collect, one item per service asked.
type StateCollectResult struct {
	Items []Collected `json:"items"`
}

// Collected is one service's runtime object as its runtime's collection
// adapter reads it: present or gone, its state words, restarts, main
// process, running of desired parts, and the resource sample when asked
// and the runtime takes one. Error says why the service could not be
// read (the others still are).
type Collected struct {
	Service  string  `json:"service"`
	Present  bool    `json:"present"`
	State    string  `json:"state"`
	Restarts uint32  `json:"restarts"`
	PID      uint32  `json:"pid"`
	Running  int     `json:"running"`
	Desired  int     `json:"desired"`
	Sample   *Sample `json:"sample,omitempty"`
	Error    Text    `json:"error,omitempty"`
}

// StateHostResult is the host agent's fixed layout: the install root,
// the ops identity plain services run as, the launcher units run for
// env:/arg: credential delivery and airctl's own directories and units.
// It holds nothing an admin changes while the host agent runs (the
// service roots are state.roots).
type StateHostResult struct {
	Root     string `json:"root"`
	OpsUser  string `json:"ops_user"`
	OpsGroup string `json:"ops_group"`
	CredExec string `json:"cred_exec"`
	// ServiceBackups is the directory service archives are published
	// under (<service_backups>/<service>/<archive>).
	ServiceBackups string `json:"service_backups"`
	// ServiceSecrets is the host agent's service secrets directory (the
	// secret files, secretref.VersionPath).
	ServiceSecrets string `json:"service_secrets"`
	// KeyMode is the key secret files are encrypted with ("host").
	KeyMode string `json:"key_mode"`
	// Units are the units of airctl's own services the host agent is
	// configured with, by name ("control"); a missing name is not configured.
	Units map[string]string `json:"units"`
	// PlacementRoot is the directory system.cert.place writes under (""
	// when placement is not configured).
	PlacementRoot string `json:"placement_root,omitempty"`
}

// StateRootsResult is the service roots as configured now: a managed
// root names the home a service's directory lies in (the one marked
// default is the home of a service whose contract names none),
// monitor_default whether a service there is monitored when its
// contract does not say.
type StateRootsResult struct {
	Roots []ServiceRoot `json:"roots"`
}

// ArchiveChunkBytes is the preferred raw size of one backup transfer chunk
// (same budget as monitor scan pages): each chunk must fit in MaxFrame after
// JSON/base64 wrapping.
const ArchiveChunkBytes = 1 << 20

// StateBackupStreamParams asks the host agent to stream a deterministic tar
// for a service (docker/systemd) or whitelisted host_paths.
type StateBackupStreamParams struct {
	SourceKind  string   `json:"source_kind"`
	ServiceName string   `json:"service_name,omitempty"`
	Mounts      []string `json:"mounts,omitempty"`
	Paths       []string `json:"paths,omitempty"`
}

// StateBackupStreamFrame is one streamed chunk (More=true) or final summary (More=false)
// of state.backup.stream.
type StateBackupStreamFrame struct {
	Data   []byte `json:"data,omitempty"`
	Bytes  int64  `json:"bytes,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
}

// StateRestoreStreamParams asks the host agent to restore a decrypted tar stream
// received via session.input frames into a service or host_paths.
type StateRestoreStreamParams struct {
	SourceKind  string        `json:"source_kind"`
	ServiceName string        `json:"service_name,omitempty"`
	Mounts      []string      `json:"mounts,omitempty"`
	Create      *DockerCreate `json:"create,omitempty"`
}

// StateRestoreStreamResult summarizes a completed state.restore.stream operation.
type StateRestoreStreamResult struct {
	Bytes          int64  `json:"bytes"`
	NewContainerID string `json:"new_container_id,omitempty"`
}

// RuntimeStatus is a runtime's availability: not_installed, stopped,
// unreachable or ready.
type RuntimeStatus struct {
	State    string `json:"state"`
	Version  string `json:"version,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
	Reason   Text   `json:"reason,omitempty"`
	// Flavor is the engine behind the docker runtime's API (docker or
	// podman; "" for the other runtimes).
	Flavor string `json:"flavor,omitempty"`
	// Unsupported are the runtime-scope extensions the engine cannot do,
	// by name, each with why.
	Unsupported map[string]Text `json:"unsupported,omitempty"`
}

// RuntimeListResult is every runtime's availability, by kind
// (state.runtimes, runtime.list; data of host.runtime_changed).
type RuntimeListResult struct {
	Runtimes map[string]RuntimeStatus `json:"runtimes"`
}

// RuntimeStartParams names the runtime to start (docker).
type RuntimeStartParams struct {
	Runtime string `json:"runtime"`
}

// DockerInventory is what the Docker engine holds beside containers.
type DockerInventory struct {
	Images   []DockerImage   `json:"images"`
	Networks []DockerNetwork `json:"networks"`
	Volumes  []DockerVolume  `json:"volumes"`
}

// DockerImage is one image: its ID, tags, size in bytes and creation
// time (unix seconds).
type DockerImage struct {
	ID      string   `json:"id"`
	Tags    []string `json:"tags"`
	Size    int64    `json:"size"`
	Created int64    `json:"created"`
}

// DockerNetwork is one network: its ID, name, driver and scope, whether
// it is internal (no outside access) or one of the engine's own (never
// removed), its creation time (unix seconds; 0 when the engine does not
// say), labels and driver options, its address pools and the containers
// on it (names, sorted: network.remove refuses while there are any).
type DockerNetwork struct {
	ID        string            `json:"id"`
	Name      string            `json:"name"`
	Driver    string            `json:"driver"`
	Scope     string            `json:"scope"`
	Internal  bool              `json:"internal"`
	Builtin   bool              `json:"builtin"`
	CreatedAt int64             `json:"created_at"`
	Labels    map[string]string `json:"labels"`
	Options   map[string]string `json:"options"`
	Subnets   []DockerSubnet    `json:"subnets"`
	Users     []string          `json:"users"`
}

// DockerSubnet is one address pool of a network.
type DockerSubnet struct {
	Subnet  string `json:"subnet"`
	Gateway string `json:"gateway"`
}

// DockerVolume is one volume: its name, driver, scope and mountpoint,
// its creation time (unix seconds; 0 when the engine does not say),
// labels and driver options, and the containers that mount it (names,
// sorted, stopped ones too: volume.remove refuses while there are any).
type DockerVolume struct {
	Name       string            `json:"name"`
	Driver     string            `json:"driver"`
	Scope      string            `json:"scope"`
	Mountpoint string            `json:"mountpoint"`
	CreatedAt  int64             `json:"created_at"`
	Labels     map[string]string `json:"labels"`
	Options    map[string]string `json:"options"`
	Users      []string          `json:"users"`
}

// StateServiceResult is what the machine reports: per service, and the
// host's listening sockets and running containers. Machine facts only.
type StateServiceResult struct {
	Services  []ServiceObservation `json:"services"`
	Listeners []ListenerFact       `json:"listeners"`
}

// ServiceObservation: the unit's state, its configured identity and
// ExecStart (as systemd reports them), the main process and its identity,
// the unit's drop-ins and the digest of airctl's artifact on disk.
type ServiceObservation struct {
	Name    string     `json:"name"`
	Runtime string     `json:"runtime"`
	Ref     RuntimeRef `json:"ref"`
	// Phase is the runtime-independent phase (absent, stopped, starting,
	// running, degraded, paused, stopping, failed, unknown) and Reason
	// what the phase alone does not say.
	Phase   string `json:"phase"`
	Reason  Text   `json:"reason,omitempty"`
	Present bool   `json:"present"`
	// Replaced, for an absent object, is the identity of the object now
	// under its name (a container recreated under the same name: its ID).
	Replaced       string        `json:"replaced,omitempty"`
	Native         ServiceNative `json:"native"`
	Capabilities   Capabilities  `json:"capabilities"`
	RunUser        string        `json:"run_user,omitempty"`
	ArtifactDigest string        `json:"artifact_digest,omitempty"`
	// RunUID/RunGID resolve the registered run identity on this host (-1
	// when it does not resolve).
	RunUID         int64        `json:"run_uid"`
	RunGID         int64        `json:"run_gid"`
	Process        *ProcessFact `json:"process,omitempty"`
	ListeningPorts []int        `json:"listening_ports,omitempty"`
	// Artifact is the text of airctl's artifact (when asked for).
	Artifact string `json:"artifact,omitempty"`
	Error    Text   `json:"error,omitempty"`
}

// RuntimeRef is the object a service is in its runtime: exactly the
// branch of Kind is set.
type RuntimeRef struct {
	Kind    string      `json:"kind"` // systemd|docker|kube
	Systemd *SystemdRef `json:"systemd,omitempty"`
	Docker  *DockerRef  `json:"docker,omitempty"`
	Kube    *KubeRef    `json:"kube,omitempty"`
}

// KubeRef is a workload: its namespace, kind and name, its UID (empty in
// a request that names it only) and the replicas a start restores.
type KubeRef struct {
	Namespace string `json:"namespace"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	UID       string `json:"uid"`
	Replicas  int    `json:"replicas"`
}

// DockerRef is a container: its name and its full ID (64 hex digits;
// empty in a registration request, which names the container only).
type DockerRef struct {
	Name string `json:"name"`
	ID   string `json:"id"`
	// Project names a compose project instead (Name and ID empty).
	Project string `json:"project,omitempty"`
}

// SystemdRef is a systemd unit.
type SystemdRef struct {
	Unit string `json:"unit"`
}

// ServiceNative is what the runtime itself reports of the object (the
// branch of the service's runtime).
type ServiceNative struct {
	Systemd *SystemdNative `json:"systemd,omitempty"`
	Docker  *DockerNative  `json:"docker,omitempty"`
	Compose *ComposeNative `json:"compose,omitempty"`
	Kube    *KubeNative    `json:"kube,omitempty"`
}

// KubeNative is a workload as the cluster reports it.
type KubeNative struct {
	UID                string            `json:"uid"`
	Namespace          string            `json:"namespace"`
	Kind               string            `json:"kind"`
	Name               string            `json:"name"`
	Replicas           int               `json:"replicas"`
	Ready              int               `json:"ready"`
	Updated            int               `json:"updated"`
	Available          int               `json:"available"`
	Generation         int64             `json:"generation"`
	ObservedGeneration int64             `json:"observed_generation"`
	Images             []string          `json:"images"`
	Selector           string            `json:"selector"`
	Pods               []KubePod         `json:"pods"`
	HPA                string            `json:"hpa,omitempty"`
	ManagedBy          string            `json:"managed_by,omitempty"`
	Helm               bool              `json:"helm"`
	Labels             map[string]string `json:"labels"`
	HostPaths          []string          `json:"host_paths"`
}

// KubePod is one pod of a workload.
type KubePod struct {
	Name      string `json:"name"`
	Phase     string `json:"phase"`
	Node      string `json:"node"`
	IP        string `json:"ip"`
	Ready     bool   `json:"ready"`
	Restarts  int    `json:"restarts"`
	Waiting   string `json:"waiting,omitempty"`
	StartedAt string `json:"started_at"`
}

// SystemdNative is the unit as systemd reports it.
type SystemdNative struct {
	LoadState      string   `json:"load_state"`
	LoadError      string   `json:"load_error,omitempty"`
	ActiveState    string   `json:"active_state"`
	SubState       string   `json:"sub_state"`
	UnitFileState  string   `json:"unit_file_state"`
	FragmentPath   string   `json:"fragment_path,omitempty"`
	DropIns        []string `json:"drop_ins,omitempty"`
	ExecStart      []string `json:"exec_start,omitempty"`
	User           string   `json:"user,omitempty"`
	Group          string   `json:"group,omitempty"`
	WorkingDir     string   `json:"working_dir,omitempty"`
	MainPID        uint32   `json:"main_pid,omitempty"`
	NRestarts      uint32   `json:"n_restarts,omitempty"`
	ExecMainStatus int32    `json:"exec_main_status,omitempty"`
	CanReload      bool     `json:"can_reload"`
}

// DockerNative is a container as the engine's inspect reports it.
type DockerNative struct {
	ID           string            `json:"id"`
	Name         string            `json:"name"`
	Status       string            `json:"status"`           // created|running|paused|restarting|removing|exited|dead
	Health       string            `json:"health,omitempty"` // starting|healthy|unhealthy
	ExitCode     int               `json:"exit_code"`
	OOMKilled    bool              `json:"oom_killed"`
	RestartCount int               `json:"restart_count"`
	Restart      string            `json:"restart"` // the restart policy: no|always|unless-stopped|on-failure[:N]
	Image        string            `json:"image"`
	ImageID      string            `json:"image_id"`
	StartedAt    string            `json:"started_at"`
	Ports        []DockerPort      `json:"ports"`
	Mounts       []DockerMount     `json:"mounts"`
	Networks     []string          `json:"networks"`
	Labels       map[string]string `json:"labels"`
}

// DockerPort is one published port.
type DockerPort struct {
	ContainerPort int    `json:"container_port"`
	Proto         string `json:"proto"`
	HostIP        string `json:"host_ip"`
	HostPort      int    `json:"host_port"`
}

// DockerMount is one mount of a container.
type DockerMount struct {
	Type        string `json:"type"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	RW          bool   `json:"rw"`
}

// Capabilities is what can be done with a service now: each lifecycle
// action (start, stop, restart, reload, enable, disable), each generic
// read (logs, logs.follow, stats) and each service-scope extension of
// its runtime (by name, Extensions), with the panels of its runtime
// (PanelDescriptor IDs).
type Capabilities struct {
	Ops    map[string]Support `json:"ops"`
	Read   map[string]Support `json:"read"`
	Ext    map[string]Support `json:"ext"`
	Panels []string           `json:"panels"`
}

// Support is whether one operation is possible now; Reason says why not.
type Support struct {
	OK     bool `json:"ok"`
	Reason Text `json:"reason,omitempty"`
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

// OwnedResult is the host agent's owned ledger: every machine object it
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
	Seq        int64  `json:"seq"`
	TS         int64  `json:"ts"`
	UID        uint32 `json:"uid"`
	PID        int32  `json:"pid"`
	Account    string `json:"account"`
	Delegate   string `json:"delegate"`
	Via        string `json:"via"`
	Op         string `json:"op"`
	Target     string `json:"target"`
	Request    string `json:"request_sha256"`
	Body       string `json:"body"`
	Decision   string `json:"decision"`
	Rule       string `json:"rule"`
	ReasonCode string `json:"reason_code"`
	Detail     string `json:"detail"`
	Outcome    string `json:"outcome"`
	Code       string `json:"code"`
	OpID       string `json:"op_id"`
	RequestID  string `json:"request_id"`
	Phase      string `json:"phase"`
	PrevHash   string `json:"prev_hash"`
	Hash       string `json:"hash"`
}

type AuditVerifyResult struct {
	Records int64  `json:"records"`
	OK      bool   `json:"ok"`
	BadSeq  int64  `json:"bad_seq,omitempty"`
	Head    string `json:"head"`
	Text    Text   `json:"text"`
}

type AccessResult struct {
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
	Role           string     `json:"role"`
	Version        int64      `json:"version"`
	Rules          []RoleRule `json:"rules"`
	Digest         string     `json:"digest"`
	Source         string     `json:"source"` // managed|edit|reset|rollback
	TemplateDigest string     `json:"template_digest"`
	CreatedBy      string     `json:"created_by"`
	CreatedAt      int64      `json:"created_at"`
}

// AccessRoleResult is a role and its version in effect (none for admin).
type AccessRoleResult struct {
	Role    Role         `json:"role"`
	Current *RoleVersion `json:"current"`
}

// AccessRoleHistoryResult lists a role's versions, oldest first.
type AccessRoleHistoryResult struct {
	Versions []RoleVersion `json:"versions"`
}

// AccessRoleVersionResult is the version a create, edit, reset or
// rollback published.
type AccessRoleVersionResult struct {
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

type AccessDecision struct {
	Allow bool   `json:"allow"`
	Rule  string `json:"rule"`
	// ReasonCode is the reason as a fixed word (the contract's
	// reason_codes, catalog reason.<code>); Detail says it in English
	// for logs and errors.
	ReasonCode string `json:"reason_code"`
	Detail     string `json:"detail"`
	// Roles are the role versions held (role/<name>@<version>) and
	// AuthzRevision the authorization revision the decision was made on.
	Roles         []string `json:"roles"`
	AuthzRevision int64    `json:"authz_revision"`
	// Fields is the explicit result-field projection the allow grants.
	Fields FieldSet `json:"fields"`
}

type AccessExplainResult struct {
	Account  string         `json:"account"`
	Op       string         `json:"op"`
	Resource string         `json:"resource"`
	Decision AccessDecision `json:"decision"`
	// Trace is how the decision was reached, step by step (catalog keys
	// trace.*).
	Trace []Text `json:"trace"`
}

// ---- monitor ----

// MonitorItemsParams filters service.discovery.items by category and
// service root ("" = all).
type MonitorItemsParams struct {
	Category string `json:"category"` // service|explained|unregistered|group|ignored
	Root     string `json:"root"`
}

// MonitorFindingsParams filters service.monitor.findings.
type MonitorFindingsParams struct {
	Open bool `json:"open"`
}

// MonitorCheckParams asks for a post-deploy health check.
type MonitorCheckParams struct {
	Name string `json:"name"`
	// WindowSeconds is the stability window (default 10, at most 120).
	WindowSeconds int `json:"window_seconds"`
}

// MonitorItem is one entry of a service root down to its service
// level, with the discovery rule that attributed it (R1 ignored, R2 a
// service's directory, R3 covered by a service's paths or anchors, R4
// explained by an unclaimed runtime object, R5 unregistered, group).
type MonitorItem struct {
	Path      string   `json:"path"`
	Root      string   `json:"root"`
	Group     string   `json:"group,omitempty"`
	Name      string   `json:"name"`
	Category  string   `json:"category"`
	Rule      string   `json:"rule"`
	Services  []string `json:"services"`
	Object    string   `json:"object,omitempty"`
	Severity  string   `json:"severity,omitempty"`
	Truncated bool     `json:"truncated,omitempty"`
	UID       uint32   `json:"uid"`
	GID       uint32   `json:"gid"`
	Mode      uint32   `json:"mode"`
	IsDir     bool     `json:"is_dir"`
	FirstSeen int64    `json:"first_seen"`
	LastSeen  int64    `json:"last_seen"`
}

// MonitorScanParams bound a scan. None scans the managed roots; all
// scans every root and runtime (mode full: the only scan whose absences
// resolve findings); roots names roots of any mode, runtimes the
// runtimes whose objects are listed (none = all), path keeps the roots
// and entries on one absolute directory's line. Anything but all is
// mode scoped.
type MonitorScanParams struct {
	All      bool     `json:"all,omitempty"`
	Roots    []string `json:"roots,omitempty"`
	Runtimes []string `json:"runtimes,omitempty"`
	Path     string   `json:"path,omitempty"`
}

// MonitorScanInfo describes one scan (times in unix milliseconds; mode
// full, incremental or scoped).
type MonitorScanInfo struct {
	Mode       string `json:"mode"`
	StartedAt  int64  `json:"started_at"`
	FinishedAt int64  `json:"finished_at"`
	Complete   bool   `json:"complete"`
	Entries    int    `json:"entries"`
	Findings   int    `json:"findings"`
	Error      string `json:"error,omitempty"`
	MaxDepth   int    `json:"max_depth,omitempty"`
	MaxEntries int    `json:"max_entries,omitempty"`
	BudgetMs   int64  `json:"budget_ms,omitempty"`
}

// MonitorItemsResult lists the service roots, their items and the
// runtime objects the last scan attributed (rules R6 claimed, R7 member
// of a project, R8 split project, pending).
type MonitorItemsResult struct {
	Roots    []ServiceRoot     `json:"roots"`
	Items    []MonitorItem     `json:"items"`
	Objects  []DiscoveryObject `json:"objects"`
	LastScan *MonitorScanInfo  `json:"last_scan,omitempty"`
}

// DiscoveryObject is a runtime object (compose project, container or
// Kubernetes workload) and its attribution.
type DiscoveryObject struct {
	Key     string   `json:"key"`  // the runtime-qualified object: docker:compose/<project> | docker:container/<name> | kube:<namespace>/<kind>/<name>
	Kind    string   `json:"kind"` // project|container|workload
	Name    string   `json:"name"`
	Project string   `json:"project,omitempty"`
	Anchors []string `json:"anchors"`
	Rule    string   `json:"rule"`
	Service string   `json:"service,omitempty"`
	Reason  string   `json:"reason,omitempty"`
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

// ServiceRoot is one directory of services and its rules: its name and
// path (a managed root lies below the install root, by default at
// <root>/<name>; a watched one anywhere outside .airctl), its pattern
// ({service}, {group}/{service} or {group}/{group}/{service}: one per
// root), its mode (managed: services are created in it and an
// unregistered entry is a warning; watch: scanned only, an unregistered
// entry is information), whether new services there start monitored,
// the entry names it ignores (glob patterns; default: hidden entries and
// README-like notes), whether it is the default root (exactly one
// managed root: the home of a service naming none) and whether it is
// builtin (made by the install: it cannot be removed, stays managed and
// keeps its path; set by the host agent, never by a client).
type ServiceRoot struct {
	Name           string   `json:"name"`
	Path           string   `json:"path"`
	Pattern        string   `json:"pattern"`
	Mode           string   `json:"mode"`
	MonitorDefault bool     `json:"monitor_default"`
	Ignore         []string `json:"ignore"`
	Default        bool     `json:"default"`
	Builtin        bool     `json:"builtin"`
}

// DiscoveryConfigParams replaces the service roots (a builtin root must
// stay; exactly one managed root is the default; an empty path of a
// managed root is <root>/<name>, nil ignore the defaults; builtin is
// ignored: the host agent keeps it).
type DiscoveryConfigParams struct {
	Roots []ServiceRoot `json:"roots"`
}

// DiscoveryConfigResult is the effective service roots.
type DiscoveryConfigResult struct {
	Roots []ServiceRoot `json:"roots"`
}

// Discovery outcomes of one runtime object (DiscoveryPendingItem.Outcome).
const (
	DiscoveryRegistered = "registered" // a service names it (or its project)
	DiscoveryPending    = "pending"    // discovery registers it (mode auto, once stable) or waits for an admin (suggest)
	DiscoverySkipped    = "skipped"    // discovery leaves it alone: Reason says why
	DiscoveryIgnored    = "ignored"    // an admin keeps discovery off it
)

// DiscoveryPendingResult is what discovery sees in the docker runtime and
// what it does with each object, and why.
type DiscoveryPendingResult struct {
	Mode string `json:"mode"` // auto|suggest|off
	// Ready is whether the docker runtime answered (when not, nothing is
	// judged gone).
	Ready   bool                   `json:"ready"`
	LastRun int64                  `json:"last_run"` // unix seconds; 0 = never
	Items   []DiscoveryPendingItem `json:"items"`
}

// DiscoveryPendingItem is one runtime object discovery considered: a
// compose project (registered as one service named for the project) or
// a container outside any project.
type DiscoveryPendingItem struct {
	Key     string   `json:"key"`  // compose/<project> | container/<name>
	Kind    string   `json:"kind"` // project|container
	Name    string   `json:"name"`
	Service string   `json:"service"` // the service it is (or would be) registered as
	Outcome string   `json:"outcome"` // registered|pending|skipped|ignored
	Rule    string   `json:"rule,omitempty"`
	Reason  string   `json:"reason,omitempty"`
	Status  string   `json:"status"`
	Image   string   `json:"image,omitempty"`
	Members []string `json:"members,omitempty"`
	Anchors []string `json:"anchors"`
	// Source is the registration source that listed it (docker; "" for
	// a registration whose object is gone).
	Source string `json:"source,omitempty"`
	// Roots are the service roots its anchors lie in (discovery is not
	// bounded by them: this only places it).
	Roots []string `json:"roots"`
	// StableAt is when the object becomes stable enough to register
	// (unix seconds; 0 = it is).
	StableAt int64 `json:"stable_at,omitempty"`
	// MissingSince is when the object of an automatic registration went
	// (unix seconds; 0 = present); it is removed after the grace.
	MissingSince int64 `json:"missing_since,omitempty"`
}

// DiscoveryIgnoreParams keeps discovery off an object (Key as pending
// lists it) or, with Unignore, lets it back on.
type DiscoveryIgnoreParams struct {
	Key      string `json:"key"`
	Unignore bool   `json:"unignore,omitempty"`
}

// DiscoveryIgnoreResult is the objects discovery keeps off now.
type DiscoveryIgnoreResult struct {
	Ignored []string `json:"ignored"`
}

// DiscoveryRunResult is what one discovery pass did.
type DiscoveryRunResult struct {
	Mode       string   `json:"mode"`
	Ready      bool     `json:"ready"`
	Registered []string `json:"registered"`
	Refreshed  []string `json:"refreshed"`
	Removed    []string `json:"removed"`
	Pending    int      `json:"pending"`
	Skipped    int      `json:"skipped"`
	Errors     []string `json:"errors"`
}

// MonitorObserveParams is a one-shot observation of a path (no registration).
type MonitorObserveParams struct {
	Path string `json:"path"`
}

// MonitorObserveResult is the outcome of service.monitor.observe.
type MonitorObserveResult struct {
	Path   string             `json:"path"`
	Status string             `json:"status"`
	Checks []MonitorCheckItem `json:"checks"`
}

// MonitorQueryParams asks a service's time series (service.monitor.query):
// the metrics (none = those it collects), a range in unix milliseconds
// (until 0 = now; since 0 = last_seconds before until, or an hour; at
// most 90 days), a
// step in seconds (0 = every point) and its fold: avg (default), max,
// min, last or rate (a counter's increase per second).
type MonitorQueryParams struct {
	Name        string   `json:"name"`
	Metrics     []string `json:"metrics,omitempty"`
	Since       int64    `json:"since,omitempty"`
	Until       int64    `json:"until,omitempty"`
	LastSeconds int      `json:"last_seconds,omitempty"`
	StepSeconds int      `json:"step_seconds,omitempty"`
	Agg         string   `json:"agg,omitempty"`
}

// MonitorQueryResult answers service.monitor.query: one series per metric
// asked, in its order, each at most 2000 points (the newest).
type MonitorQueryResult struct {
	Name   string          `json:"name"`
	Since  int64           `json:"since"`
	Until  int64           `json:"until"`
	Series []MonitorSeries `json:"series"`
}

// MonitorSeries is one metric's points.
type MonitorSeries struct {
	Metric string         `json:"metric"`
	Unit   string         `json:"unit"`
	Points []MonitorPoint `json:"points"`
}

// MonitorPoint is one measure at a moment (unix milliseconds).
type MonitorPoint struct {
	At      int64   `json:"at"`
	Measure float64 `json:"measure"`
}

// MonitorCatalogResult answers service.monitor.catalog: what a monitoring
// page offers — the metrics (unit; source vitals, which every runtime
// reports, or sample, which a runtime may not take; counter or gauge),
// the folds, the alert comparisons, the default metrics and the limits
// the settings set.
type MonitorCatalogResult struct {
	Metrics        []MonitorMetric `json:"metrics"`
	DefaultMetrics []string        `json:"default_metrics"`
	Aggs           []string        `json:"aggs"`
	Ops            []string        `json:"ops"`
	Limits         MonitorLimits   `json:"limits"`
}

// MonitorMetric describes one metric.
type MonitorMetric struct {
	Name    string `json:"name"`
	Unit    string `json:"unit"`
	Source  string `json:"source"`
	Counter bool   `json:"counter"`
}

// MonitorLimits bound a service's collection and alerts.
type MonitorLimits struct {
	DefaultIntervalSeconds int `json:"default_interval_seconds"`
	MinIntervalSeconds     int `json:"min_interval_seconds"`
	MaxIntervalSeconds     int `json:"max_interval_seconds"`
	DefaultRetentionDays   int `json:"default_retention_days"`
	MaxRetentionDays       int `json:"max_retention_days"`
	MaxAlerts              int `json:"max_alerts"`
	MaxForSeconds          int `json:"max_for_seconds"`
}

// MonitorAlertsResult answers service.monitor.alerts: the alert rules
// firing now, by service.
type MonitorAlertsResult struct {
	Alerts []MonitorAlert `json:"alerts"`
}

// MonitorAlert is one firing rule: the measure it judged and since
// when the metric breaches (unix milliseconds).
type MonitorAlert struct {
	Service string           `json:"service"`
	Rule    MonitorAlertRule `json:"rule"`
	Measure float64          `json:"measure"`
	Since   int64            `json:"since"`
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
	NodeID    string `json:"node_id,omitempty"`
	Topic     string `json:"topic"`
	Severity  string `json:"severity"`
	Subject   string `json:"subject"`
	Title     Text   `json:"title"`
	Body      Text   `json:"body"`     // Key "" = no body
	Audience  string `json:"audience"` // admins | account:NAME | role:NAME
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

// NotifyChannelIDParams identifies one notification channel.
type NotifyChannelIDParams struct {
	ID string `json:"id"`
}

// NotifyChannelCreateParams creates a notification delivery channel.
type NotifyChannelCreateParams struct {
	Name     string          `json:"name" audit:"keep"`
	Kind     string          `json:"kind" audit:"keep"`
	Disabled bool            `json:"disabled,omitempty" audit:"keep"`
	Config   json.RawMessage `json:"config" audit:"keep"`
	Secret   json.RawMessage `json:"secret,omitempty" audit:"drop"`
}

// NotifyChannelUpdateParams updates a notification delivery channel.
// An empty Secret preserves the existing sealed secret.
type NotifyChannelUpdateParams struct {
	ID     string          `json:"id" audit:"keep"`
	Name   string          `json:"name,omitempty" audit:"keep"`
	State  string          `json:"state,omitempty" audit:"keep"`
	Config json.RawMessage `json:"config,omitempty" audit:"keep"`
	Secret json.RawMessage `json:"secret,omitempty" audit:"drop"`
}

// NotifyChannelInfo is the read projection of a notification channel (write-only secrets).
type NotifyChannelInfo struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Kind      string          `json:"kind"`
	Enabled   bool            `json:"enabled"`
	Config    json.RawMessage `json:"config"`
	HasSecret bool            `json:"has_secret"`
	CreatedAt int64           `json:"created_at"`
	UpdatedAt int64           `json:"updated_at"`
}

// NotifyChannelListResult lists configured notification channels.
type NotifyChannelListResult struct {
	Channels []NotifyChannelInfo `json:"channels"`
}

// NotifyChannelTestResult reports the outcome of a test delivery.
type NotifyChannelTestResult struct {
	OK         bool   `json:"ok"`
	StatusCode int    `json:"status_code,omitempty"`
	LatencyMS  int64  `json:"latency_ms"`
	Error      string `json:"error,omitempty"`
}

// NotifyKindSummary summarizes channels and circuit breaker states for one channel kind.
type NotifyKindSummary struct {
	Kind         string `json:"kind"`
	Total        int64  `json:"total"`
	Enabled      int64  `json:"enabled"`
	OpenCircuits int64  `json:"open_circuits"`
}

// NotifyPipelineStatusResult reports the Hub notification delivery pipeline state.
type NotifyPipelineStatusResult struct {
	QueueByState       map[string]int64    `json:"queue_by_state"`
	DeadCount          int64               `json:"dead_count"`
	ActiveSignals      int64               `json:"active_signals"`
	SpokeLagMax        int64               `json:"spoke_lag_max"`
	SpokeOverflowNodes int64               `json:"spoke_overflow_nodes"`
	Kinds              []NotifyKindSummary `json:"kinds"`
}

// NodeNotifyStateItem is one coalesced fingerprint state transition reported by a Spoke.
type NodeNotifyStateItem struct {
	Seq            int64             `json:"seq"`
	Fingerprint    string            `json:"fingerprint"`
	Topic          string            `json:"topic"`
	Scope          string            `json:"scope,omitempty"`
	Severity       string            `json:"severity"`
	State          string            `json:"state"`
	Transient      bool              `json:"transient,omitempty"`
	RepeatCount    int               `json:"repeat_count,omitempty"`
	FlapCount      int               `json:"flap_count,omitempty"`
	FirstFiredAt   int64             `json:"first_fired_at,omitempty"`
	LastFiredAt    int64             `json:"last_fired_at,omitempty"`
	LastResolvedAt int64             `json:"last_resolved_at,omitempty"`
	Subject        string            `json:"subject,omitempty"`
	Title          Text              `json:"title"`
	Body           Text              `json:"body,omitempty"`
	Labels         map[string]string `json:"labels,omitempty"`
	OccurredAt     int64             `json:"occurred_at"`
}

// NodeNotifyEventItem is one fingerprint-less one-shot event reported by a Spoke.
type NodeNotifyEventItem struct {
	Seq        int64             `json:"seq"`
	Topic      string            `json:"topic"`
	Scope      string            `json:"scope,omitempty"`
	Severity   string            `json:"severity"`
	Subject    string            `json:"subject,omitempty"`
	Title      Text              `json:"title"`
	Body       Text              `json:"body,omitempty"`
	Labels     map[string]string `json:"labels,omitempty"`
	OccurredAt int64             `json:"occurred_at"`
}

// NodeNotifyOverflowState carries the Spoke outbox overflow level state on its
// own monotonic sequence space, orthogonal to fingerprinted state_seq and event_seq.
type NodeNotifyOverflowState struct {
	Seq     int64            `json:"seq"`
	Active  bool             `json:"active"`
	Dropped int64            `json:"dropped"`
	ByTopic map[string]int64 `json:"by_topic,omitempty"`
	TopFP   map[string]int64 `json:"top_fp,omitempty"`
	LastAt  int64            `json:"last_at,omitempty"`
}

// NodeNotifyReportParams carries a Spoke->Hub notification forwarding batch or snapshot page.
type NodeNotifyReportParams struct {
	NodeID       string                   `json:"node_id,omitempty"`
	SpokeEpoch   string                   `json:"spoke_epoch"`
	HubEpoch     string                   `json:"hub_epoch,omitempty"`
	SnapshotID   string                   `json:"snapshot_id,omitempty"`
	SnapshotDone bool                     `json:"snapshot_done,omitempty"`
	IsSnapshot   bool                     `json:"is_snapshot,omitempty"`
	LagEstimate  int64                    `json:"lag_estimate,omitempty"`
	States       []NodeNotifyStateItem    `json:"states,omitempty"`
	Events       []NodeNotifyEventItem    `json:"events,omitempty"`
	Overflow     *NodeNotifyOverflowState `json:"overflow,omitempty"`
}

// NodeNotifyRejected identifies a single rejected item so the Spoke advances past poison pills.
type NodeNotifyRejected struct {
	Seq    int64  `json:"seq"`
	Stream string `json:"stream"` // "state" | "event"
	Reason string `json:"reason"`
}

// NodeNotifyReportResult acknowledges a Spoke->Hub notification batch.
type NodeNotifyReportResult struct {
	HubEpoch         string               `json:"hub_epoch"`
	SnapshotRequired bool                 `json:"snapshot_required,omitempty"`
	AckedStateSeq    int64                `json:"acked_state_seq"`
	AckedEventSeq    int64                `json:"acked_event_seq"`
	AckedOverflowSeq int64                `json:"acked_overflow_seq"`
	RejectedSeqs     []NodeNotifyRejected `json:"rejected_seqs,omitempty"`
	RetryAfterMS     int64                `json:"retry_after_ms,omitempty"`
}

// StateAccountsResult is the reply to state.accounts: every local user
// and group, sorted by name.
type StateAccountsResult struct {
	Users  []HostUserFact  `json:"users"`
	Groups []HostGroupFact `json:"groups"`
}

// HostUserFact is one passwd entry plus the two sudo sources the
// observer reports.
type HostUserFact struct {
	Name      string `json:"name"`
	UID       uint32 `json:"uid"`
	GID       uint32 `json:"gid"`
	Home      string `json:"home"`
	Shell     string `json:"shell"`
	SudoGroup bool   `json:"sudo_group,omitempty"`
	Sudoers   bool   `json:"sudoers,omitempty"`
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

// GeneratedKey is a key pair the host agent generated for a user.
type GeneratedKey struct {
	Path      string `json:"path"`
	PublicKey string `json:"public_key"`
}

// FsScanned is the summary of one completed scan (event monitor.scanned).
// Findings travel in monitor.scanned_chunk events under the same ScanID;
// the control plane assembles them before ingest. Chunks may be 0 when
// there were no findings.
type FsScanned struct {
	ScanID   string `json:"scan_id"`
	Mode     string `json:"mode"`
	Complete bool   `json:"complete"`
	// Truncated are the items whose deep walk hit a limit: findings below
	// them are kept even when absent (they may not have been reached).
	Truncated    []string `json:"truncated,omitempty"`
	StartedAt    int64    `json:"started_at"`
	FindingCount int      `json:"finding_count"`
	Chunks       int      `json:"chunks"`
}

// FsScanChunk is one page of findings for a scan (event monitor.scanned_chunk).
type FsScanChunk struct {
	ScanID   string      `json:"scan_id"`
	Index    int         `json:"index"`
	Total    int         `json:"total"`
	Findings []FsFinding `json:"findings"`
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
