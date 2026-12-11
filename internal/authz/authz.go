// Package authz decides whether a principal may invoke an operation.
// Pure: the daemon resolves the principal (SO_PEERCRED + policy) first.
package authz

import (
	"fmt"
	"sort"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// Role names.
const (
	RoleAdmin  = "admin"
	RoleAnyone = "anyone"
)

// Principal is the kernel-attested caller.
type Principal struct {
	UID    uint32
	GID    uint32
	PID    int32
	User   string
	Groups []string
	Admin  bool
}

// Role returns the principal's role name.
func (p Principal) Role() string {
	if p.Admin {
		return RoleAdmin
	}
	return RoleAnyone
}

// IsAdmin decides admin membership from policy: uid 0, a listed user, or a
// member of a listed group.
func IsAdmin(uid uint32, user string, groups, adminUsers, adminGroups []string) bool {
	if uid == 0 {
		return true
	}
	for _, u := range adminUsers {
		if u == user {
			return true
		}
	}
	for _, g := range groups {
		for _, ag := range adminGroups {
			if g == ag {
				return true
			}
		}
	}
	return false
}

// Rule decides one operation.
type Rule int

const (
	Anyone Rule = iota + 1
	Admin
	SelfOrAdmin
)

// Rules is the authorization table: exactly one rule per operation.
// "anyone*" operations in the spec are Anyone here; the use case then
// requires admin for privileged services based on the stored record.
var Rules = map[api.Op]Rule{
	api.OpWhoami: Anyone, api.OpHealth: Anyone,
	api.OpStatus: Anyone, api.OpEvents: Anyone,

	api.OpServiceCreate: Anyone, api.OpServiceDelete: Anyone, api.OpServiceInstall: Anyone,
	api.OpServiceStart: Anyone, api.OpServiceStop: Anyone, api.OpServiceRestart: Anyone,
	api.OpServiceDisable: Anyone, api.OpServiceUninstall: Anyone, api.OpServiceList: Anyone,
	api.OpServiceStatus: Anyone, api.OpServiceLogs: Anyone, api.OpServiceUnit: Admin,
	api.OpServiceBackup: Anyone, api.OpServiceAdopt: Admin, api.OpServiceRestore: Admin,
	api.OpServiceRegister: Admin, api.OpServiceApproveRunAs: Admin, api.OpServiceRevokeRunAs: Admin,
	api.OpServiceApproveSandbox: Admin, api.OpServiceRevokeSandbox: Admin,
	api.OpServiceSetDesired: Anyone, // the use case requires admin unless the service is plain
	api.OpReconcilePlan:     Anyone, api.OpReconcileApply: Admin,

	api.OpUserCreate: Admin, api.OpUserDelete: Admin, api.OpUserDisable: Admin, api.OpUserEnable: Admin,
	api.OpUserList: Anyone, api.OpUserShow: Anyone, api.OpUserGrantSudo: Admin, api.OpUserRevokeSudo: Admin,

	api.OpGroupCreate: Admin, api.OpGroupDelete: Admin, api.OpGroupAddMember: Admin,
	api.OpGroupRemoveMember: Admin, api.OpGroupList: Anyone,

	api.OpKeyList: Anyone, api.OpKeyAdd: SelfOrAdmin, api.OpKeyDisable: SelfOrAdmin,
	api.OpKeyEnable: SelfOrAdmin, api.OpKeyRevoke: SelfOrAdmin, api.OpKeyRotate: SelfOrAdmin,
	api.OpKeyGenerate: Admin, api.OpKeyCleanup: Admin,

	api.OpSshdShow: Anyone, api.OpSshdSet: Admin,
	api.OpAptInstall: Admin,
	api.OpAuditList:  Admin, api.OpAuditVerify: Admin, api.OpAuditAnchor: Admin,
	api.OpPolicyShow: Admin, api.OpPolicySetAdminGroups: Admin,
}

// Decision is the outcome of Check.
type Decision struct {
	Allow  bool
	Reason string
}

// Check applies the rule for op. Unknown operations are denied.
func Check(op api.Op, p Principal, params any) Decision {
	rule, ok := Rules[op]
	if !ok {
		return Decision{false, "unknown operation"}
	}
	switch rule {
	case Anyone:
		return Decision{true, "anyone"}
	case Admin:
		if p.Admin {
			return Decision{true, "admin"}
		}
		return Decision{false, "requires admin"}
	case SelfOrAdmin:
		if p.Admin {
			return Decision{true, "admin"}
		}
		t, ok := params.(api.UserTarget)
		if ok && t.TargetUser() != "" && t.TargetUser() == p.User {
			return Decision{true, "self"}
		}
		return Decision{false, "requires admin or the key owner"}
	}
	return Decision{false, "no rule"}
}

// SelfCheck verifies that the operation table and the rule table agree
// with a handler set; the daemon refuses to start otherwise.
func SelfCheck(handlers map[api.Op]bool) error {
	var problems []string
	for op := range api.Ops {
		if _, ok := Rules[op]; !ok {
			problems = append(problems, "no rule: "+string(op))
		}
		if !handlers[op] {
			problems = append(problems, "no handler: "+string(op))
		}
	}
	for op := range Rules {
		if _, ok := api.Ops[op]; !ok {
			problems = append(problems, "rule for unknown op: "+string(op))
		}
	}
	for op := range handlers {
		if _, ok := api.Ops[op]; !ok {
			problems = append(problems, "handler for unknown op: "+string(op))
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return fmt.Errorf("operation tables disagree: %v", problems)
	}
	return nil
}
