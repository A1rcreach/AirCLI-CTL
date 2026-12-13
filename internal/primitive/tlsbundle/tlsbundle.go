// Package tlsbundle reads a mutual TLS link's client bundle: PEM with
// the client certificate, its private key and the CA certificate, in
// that order (written by the daemon's link CA in one atomic write).
package tlsbundle

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
)

// ClientConfig is the TLS 1.3 client configuration of a bundle: it
// presents the client certificate and trusts only the bundle's CA for a
// server named serverName.
func ClientConfig(bundle []byte, serverName string) (*tls.Config, error) {
	var certs, keys [][]byte
	for rest := bundle; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		switch b.Type {
		case "CERTIFICATE":
			certs = append(certs, b.Bytes)
		case "EC PRIVATE KEY":
			keys = append(keys, b.Bytes)
		default:
			return nil, errors.New("tls bundle: unexpected PEM block " + b.Type)
		}
	}
	if len(certs) != 2 || len(keys) != 1 {
		return nil, errors.New("tls bundle: want a certificate, its key and the CA certificate")
	}
	key, err := x509.ParseECPrivateKey(keys[0])
	clear(keys[0])
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(certs[0])
	if err != nil {
		return nil, err
	}
	ca, err := x509.ParseCertificate(certs[1])
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return &tls.Config{MinVersion: tls.VersionTLS13, ServerName: serverName, RootCAs: pool,
		Certificates: []tls.Certificate{{Certificate: [][]byte{certs[0]}, PrivateKey: key, Leaf: leaf}}}, nil
}
