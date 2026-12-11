package policy

import "github.com/A1rcreach/AirCLI-CTL/internal/api"

// Class is the built-in rule class of an operation.
type Class int

// Classes.
const (
	PublicRead   Class = iota + 1 // anyone; Scope from the resource (own/public), admin full
	AdminOnly                     // admin only
	SelfOrAdmin                   // the resource owner or admin
	ServiceOp                     // admin, or a matching group grant on the service(s)
	InternalOnly                  // a daemon background loop, on a plain service
)

func (c Class) String() string {
	return [...]string{"", "public-read", "admin-only", "self-or-admin", "service-op", "internal-only"}[c]
}

// Classes is the built-in table: exactly one class per operation. The
// dispatcher refuses to start unless it covers api.Ops exactly.
var Classes = map[api.Op]Class{
	api.OpWhoami: PublicRead, api.OpHealth: PublicRead, api.OpStatus: PublicRead, api.OpEvents: PublicRead,

	api.OpServiceCreate: ServiceOp, api.OpServiceDelete: ServiceOp, api.OpServiceInstall: ServiceOp,
	api.OpServiceStart: ServiceOp, api.OpServiceStop: ServiceOp, api.OpServiceRestart: ServiceOp,
	api.OpServiceDisable: ServiceOp, api.OpServiceUninstall: ServiceOp, api.OpServiceBackup: ServiceOp,
	api.OpServiceSetDesired: ServiceOp, api.OpServiceUpdate: ServiceOp, api.OpServiceEnable: ServiceOp,
	api.OpServiceShow: PublicRead,
	api.OpServiceList: PublicRead, api.OpServiceStatus: PublicRead, api.OpServiceLogs: PublicRead,
	api.OpServiceUnit: AdminOnly, api.OpServiceAdopt: AdminOnly, api.OpServiceRestore: AdminOnly,
	api.OpServiceRegister: AdminOnly, api.OpServiceApproveRunAs: AdminOnly, api.OpServiceRevokeRunAs: AdminOnly,
	api.OpServiceApproveSandbox: AdminOnly, api.OpServiceRevokeSandbox: AdminOnly,

	api.OpSecretSet: AdminOnly, api.OpSecretRotate: AdminOnly, api.OpSecretList: AdminOnly,
	api.OpSecretShow: AdminOnly, api.OpSecretDelete: AdminOnly, api.OpSecretPrune: AdminOnly,

	api.OpNotifyList: PublicRead, api.OpNotifyCount: PublicRead,
	api.OpNotifyMarkRead: SelfOrAdmin, api.OpNotifyMarkUnread: SelfOrAdmin, api.OpNotifyMarkAllRead: SelfOrAdmin,

	api.OpMonitorItems: AdminOnly, api.OpMonitorFindings: AdminOnly, api.OpMonitorScan: AdminOnly, api.OpMonitorCheck: ServiceOp,

	api.OpReconcilePlan: PublicRead, api.OpReconcileStatus: PublicRead, api.OpReconcileApply: ServiceOp, api.OpReconcileCorrect: InternalOnly,

	api.OpUserCreate: AdminOnly, api.OpUserDelete: AdminOnly, api.OpUserDisable: AdminOnly, api.OpUserEnable: AdminOnly,
	api.OpUserList: PublicRead, api.OpUserShow: PublicRead, api.OpUserGrantSudo: AdminOnly, api.OpUserRevokeSudo: AdminOnly,

	api.OpGroupCreate: AdminOnly, api.OpGroupDelete: AdminOnly, api.OpGroupAddMember: AdminOnly,
	api.OpGroupRemoveMember: AdminOnly, api.OpGroupList: PublicRead,

	api.OpKeyList: SelfOrAdmin, api.OpKeyAdd: SelfOrAdmin, api.OpKeyDisable: SelfOrAdmin, api.OpKeyEnable: SelfOrAdmin,
	api.OpKeyRevoke: SelfOrAdmin, api.OpKeyRotate: SelfOrAdmin, api.OpKeyGenerate: AdminOnly, api.OpKeyCleanup: AdminOnly,

	api.OpSshdShow: PublicRead, api.OpSshdSet: AdminOnly,
	api.OpAptInstall: AdminOnly,
	api.OpAuditList:  AdminOnly, api.OpAuditVerify: AdminOnly, api.OpAuditAnchor: AdminOnly,

	api.OpPolicyShow: AdminOnly, api.OpPolicySetAdminGroups: AdminOnly, api.OpPolicySetAdminUsers: AdminOnly,
	api.OpPolicyGrant: AdminOnly, api.OpPolicyRevoke: AdminOnly, api.OpPolicyExplain: PublicRead,
}

// NonDelegable operations can never be granted to a group.
var NonDelegable = map[string]bool{}

func init() {
	for op, c := range Classes {
		// Only service operations are delegable; everything else is
		// admin-only by nature (or open to everyone already).
		if c != ServiceOp {
			NonDelegable[string(op)] = true
		}
	}
}

// Delegable reports whether a grant may name op (exact or "prefix.*").
func Delegable(op string) bool {
	if len(op) > 2 && op[len(op)-2:] == ".*" {
		prefix := op[:len(op)-1]
		found := false
		for o, c := range Classes {
			if len(o) > len(prefix) && string(o[:len(prefix)]) == prefix {
				if c != ServiceOp {
					continue // the wildcard simply never matches non-delegable ops
				}
				found = true
			}
		}
		return found
	}
	c, ok := Classes[api.Op(op)]
	return ok && c == ServiceOp
}
