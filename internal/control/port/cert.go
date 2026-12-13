package port

import "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/cert"

// CertRepo stores the site certificates' public records (ctl.db certs).
// Owned by control/app/cert; the gateway module reads it to refuse a site
// naming an unknown certificate.
type CertRepo interface {
	ListCerts() ([]cert.Cert, error)
	// GetCert is fault.NotFound for an unknown certificate.
	GetCert(name string) (cert.Cert, error)
	PutCert(c cert.Cert, at int64) error
	// DeleteCert is fault.NotFound for an unknown certificate.
	DeleteCert(name string) error
}
