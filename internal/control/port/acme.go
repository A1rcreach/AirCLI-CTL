package port

import (
	"context"
	"crypto"
)

// ACMEResponder serves the HTTP-01 key authorizations of the orders in
// progress (control/app/cert.Challenges).
type ACMEResponder interface {
	Put(token, keyAuth string)
	Remove(token string)
}

// ACME is the ACME client (control/adapter/acme, the only importer of
// golang.org/x/crypto/acme). It never holds a certificate's key: an order
// is finalized with the host agent's certificate request.
type ACME interface {
	// Register creates (or finds) the account of key; it returns its URL.
	Register(ctx context.Context, directory string, key crypto.Signer, contact []string) (string, error)
	// Issue orders a certificate for domains, answers the challenges
	// through r and finalizes with csr (DER); it returns the PEM chain.
	Issue(ctx context.Context, directory string, key crypto.Signer, kid string, domains []string, csr []byte, r ACMEResponder) (string, error)
}

// ACMEAccount is the ACME account of a directory: its URL and its key,
// sealed with the master key (port.SealedColumns).
type ACMEAccount struct {
	Directory string
	KID       string
	Sealed    []byte
	CreatedAt int64
}

// ACMERepo stores the ACME accounts (ctl.db acme_accounts). Owned by
// control/app/cert.
type ACMERepo interface {
	// GetACMEAccount is fault.NotFound for a directory without an account.
	GetACMEAccount(directory string) (ACMEAccount, error)
	PutACMEAccount(a ACMEAccount) error
	DeleteACMEAccount(directory string) error
}
