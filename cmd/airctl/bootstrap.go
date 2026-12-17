package main

import (
	"encoding/base64"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	did "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
)

// DefaultAdminUser is the initial administrator admin install creates in
// an empty account store (--admin-user names another).
const DefaultAdminUser = "admin"

// InitialPasswordFile is where admin install leaves a generated initial
// password (root:root 0600) for the administrator to read once, sign in
// with, change and delete.
const InitialPasswordFile = "/etc/airctl/admin-initial-password"

// minAdminPassword is the shortest password the account store accepts.
const minAdminPassword = 12

// caller is the control service's local socket as root reaches it.
type caller interface {
	Call(op api.Op, params any, out any) error
}

// adminBootstrap creates the one initial administrator of a fresh
// control service: an account holding the role admin, named User, with
// Password (nil: a generated one, written to PasswordFile through
// WriteFile). It never touches an account store that already holds
// accounts (an upgrade keeps them and their passwords), and it creates
// no account for the machine's users.
type adminBootstrap struct {
	User         string
	Password     []byte
	PasswordFile string
	WriteFile    func(path string, data []byte) error
	Secret       func(n int) []byte
	Out          io.Writer
}

// checkAdminUser holds --admin-user to the account name rules.
func checkAdminUser(name string) error {
	if err := did.ValidName(name, "--admin-user"); err != nil {
		return err
	}
	if name == did.Root || name == did.CTLService || name == did.RemoteCLI {
		return fmt.Errorf("--admin-user: %s is a reserved name, not an account", name)
	}
	return nil
}

func (b adminBootstrap) run(c caller) error {
	var accounts []api.AccountInfo
	if err := c.Call(api.OpIdentityAccountList, api.Empty{}, &accounts); err != nil {
		return fmt.Errorf("initial administrator: list the accounts: %w", err)
	}
	// resume a bootstrap that created the account but did not get to set
	// its password: the store holds that account alone, without one
	resume := len(accounts) == 1 && accounts[0].Name == b.User && !accounts[0].Password && slices.Contains(accounts[0].Roles, policy.RoleAdmin)
	if len(accounts) > 0 && !resume {
		var admins []string
		for _, a := range accounts {
			if slices.Contains(a.Roles, policy.RoleAdmin) {
				admins = append(admins, a.Name)
			}
		}
		if len(admins) == 0 {
			fmt.Fprintf(b.Out, "initial administrator: none created (the account store holds %d account(s), none of them an administrator)\n", len(accounts))
			return nil
		}
		fmt.Fprintf(b.Out, "initial administrator: kept (administrators: %s)\n", strings.Join(admins, ", "))
		return nil
	}
	if !resume {
		var r api.OpResult
		if err := c.Call(api.OpIdentityAccountCreate, api.AccountCreateParams{Name: b.User, Roles: []string{policy.RoleAdmin},
			Note: "initial administrator (airctl admin install)"}, &r); err != nil {
			return fmt.Errorf("initial administrator %s: %w", b.User, err)
		}
	}
	pw, generated := b.Password, b.Password == nil
	if generated {
		pw = []byte(base64.RawURLEncoding.EncodeToString(b.Secret(18)))
		body := "account " + b.User + "\npassword " + string(pw) + "\n"
		if err := b.WriteFile(b.PasswordFile, []byte(body)); err != nil {
			return fmt.Errorf("initial administrator %s: write %s: %w", b.User, b.PasswordFile, err)
		}
	}
	var r api.OpResult
	if err := c.Call(api.OpIdentityPasswd, api.PasswdParams{Account: b.User, Password: string(pw)}, &r); err != nil {
		return fmt.Errorf("initial administrator %s: set its password: %w", b.User, err)
	}
	if generated {
		fmt.Fprintf(b.Out, "initial administrator %s created; its password is in %s (root only): sign in, change it with airctl identity passwd, then delete the file\n", b.User, b.PasswordFile)
	} else {
		fmt.Fprintf(b.Out, "initial administrator %s created with the password read from stdin\n", b.User)
	}
	return nil
}

// readAdminPassword reads --admin-password-stdin's password (one line).
func readAdminPassword(in io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(in, 1025))
	if err != nil {
		return nil, err
	}
	b = []byte(strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r"))
	if len(b) < minAdminPassword || len(b) > 1024 {
		return nil, fmt.Errorf("--admin-password-stdin: the password must have %d..1024 characters", minAdminPassword)
	}
	return b, nil
}
