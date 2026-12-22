package module

import (
	"slices"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	acct "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/account"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// MapAccounts maps state.accounts into domain facts and fills each
// user's group membership from the group table.
func MapAccounts(res api.StateAccountsResult) ([]acct.UserFact, []acct.GroupFact) {
	groups := make([]acct.GroupFact, 0, len(res.Groups))
	for _, g := range res.Groups {
		members := g.Members
		if members == nil {
			members = []string{}
		}
		groups = append(groups, acct.GroupFact{Name: g.Name, GID: g.GID, Members: members})
	}
	users := make([]acct.UserFact, 0, len(res.Users))
	for _, u := range res.Users {
		users = append(users, acct.UserFact{
			Name: u.Name, UID: u.UID, GID: u.GID, Home: u.Home, Shell: u.Shell,
			Groups: groupsOf(u, res.Groups), SudoGroup: u.SudoGroup, Sudoers: u.Sudoers,
		})
	}
	return users, groups
}

func groupsOf(u api.HostUserFact, groups []api.HostGroupFact) []string {
	out := []string{}
	for _, g := range groups {
		if g.GID == u.GID || slices.Contains(g.Members, u.Name) {
			out = append(out, g.Name)
		}
	}
	return out
}

// OriginOf returns the host_users origin of name, empty when there is no record.
func OriginOf(recs map[string]port.HostAccount, name string) acct.Origin {
	if r, ok := recs[name]; ok {
		return acct.Origin{Kind: r.Kind}
	}
	return acct.Origin{}
}

// UserInfoOf renders a capability view as the wire UserInfo. Keys are
// attached by the caller when the grant is ScopeFull.
func UserInfoOf(v acct.UserView) api.UserInfo {
	return api.UserInfo{
		Name: v.Name, UID: v.UID, Kind: v.Kind, Manageable: v.Manageable,
		Login: v.Login, Shell: v.Shell, Disabled: v.Disabled, HasSudo: v.HasSudo,
		CanShell: v.CanShell, CanSudo: v.CanSudo, CanKeys: v.CanKeys,
		CanJoinGroup: v.CanJoinGroup, Deny: v.Deny, SudoDeny: v.SudoDeny,
		KeysDeny: v.KeysDeny, Groups: v.Groups,
	}
}

// GroupInfoOf renders a capability view as the wire GroupInfo.
func GroupInfoOf(v acct.GroupView) api.GroupInfo {
	members := v.Members
	if members == nil {
		members = []string{}
	}
	return api.GroupInfo{Name: v.Name, GID: v.GID, Manageable: v.Manageable, Members: members}
}
