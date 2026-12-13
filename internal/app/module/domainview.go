package module

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/account"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// The domain's rules read the machine through their own small views; these
// adapt the SPI to them.

// Lstat reads paths for machine.CheckTrustedProgram through files.
func Lstat(files spi.Files) func(p string) (machine.PathEntry, error) {
	return func(p string) (machine.PathEntry, error) {
		e, err := files.Lstat(p)
		return machine.PathEntry(e), err
	}
}

// Accounts reads host accounts for account.CheckRunAs through dir.
func Accounts(dir spi.Directory) account.Directory { return accounts{dir} }

type accounts struct{ spi.Directory }

func (a accounts) User(name string) (account.User, error) {
	u, err := a.Directory.User(name)
	return account.User(u), err
}

func (a accounts) Group(name string) (account.Group, error) {
	g, err := a.Directory.Group(name)
	return account.Group(g), err
}
