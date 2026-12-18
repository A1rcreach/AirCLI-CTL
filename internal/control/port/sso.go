package port

import "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/sso"

// SSORepo is the persistence port for the isolated business SSO domain.
type SSORepo interface {
	SSOAccountGet(username string) (sso.Account, bool, error)
	SSOAccountPut(a sso.Account) error
	SSOAccountList() ([]sso.Account, error)
	SSOAccountDelete(username string) error

	SSOSessionGet(idHash string) (sso.Session, bool, error)
	SSOSessionPut(s sso.Session) error
	SSOSessionDelete(idHash string) error
	SSOSessionSweep(now int64) (int64, error)

	// SSOKeyGet returns the sealed business-SSO Ed25519 ticket signing keypair.
	SSOKeyGet() (pub []byte, privSealed []byte, ok bool, err error)
	SSOKeyPut(pub []byte, privSealed []byte) error
}
