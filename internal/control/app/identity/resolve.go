// Package identity is the control plane's identity module: it turns the
// caller an entry saw into an account.
package identity

import (
	"context"
	"errors"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Root is the caller name of uid 0 on the local socket: root is not an
// account and always acts as the built-in admin role.
const Root = "root"

// Resolver maps local callers to accounts.
type Resolver struct {
	Accounts port.UnitOfWork[port.AccountRepo]
}

// ResolveUID resolves a local socket peer: uid 0 is root; any other uid
// must be bound to an enabled account, or the connection is refused.
func (r *Resolver) ResolveUID(ctx context.Context, uid uint32) (module.Caller, error) {
	if uid == 0 {
		return module.Caller{User: Root, Via: "cli"}, nil
	}
	var a port.Account
	err := r.Accounts.Read(ctx, func(repo port.AccountRepo) error {
		var err error
		a, err = repo.AccountByUID(uid)
		return err
	})
	switch {
	case errors.Is(err, fault.NotFound):
		return module.Caller{}, fault.New(fault.Denied, "uid %d is not bound to an account", uid)
	case err != nil:
		return module.Caller{}, err
	case a.Disabled:
		return module.Caller{}, fault.New(fault.Denied, "account %s is disabled", a.User)
	}
	return module.Caller{User: a.User, Via: "cli"}, nil
}
