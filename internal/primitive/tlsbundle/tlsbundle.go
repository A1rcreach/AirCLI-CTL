// Package tlsbundle reads a mutual TLS bundle: PEM with a certificate
// (a link's client, or the remote CLI entry's server), its private key
// and the CA certificate (written by the host agent's link CA in one atomic
// write).
package tlsbundle

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
)

// parse reads a bundle: the certificate with its key, and a pool of the
// CA certificate.
func parse(bundle []byte) (tls.Certificate, *x509.CertPool, error) {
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
			return tls.Certificate{}, nil, errors.New("tls bundle: unexpected PEM block " + b.Type)
		}
	}
	if len(certs) != 2 || len(keys) != 1 {
		return tls.Certificate{}, nil, errors.New("tls bundle: want a certificate, its key and the CA certificate")
	}
	key, err := x509.ParseECPrivateKey(keys[0])
	clear(keys[0])
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leaf, err := x509.ParseCertificate(certs[0])
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	ca, err := x509.ParseCertificate(certs[1])
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return tls.Certificate{Certificate: [][]byte{certs[0]}, PrivateKey: key, Leaf: leaf}, pool, nil
}

// ClientConfig is the TLS 1.3 client configuration of a bundle: it
// presents the client certificate and trusts only the bundle's CA for a
// server named serverName. The PEM blocks may come in any order as long
// as the client certificate precedes the CA certificate (a remote CLI
// joins its certificate file, certificate then CA, with its key file).
func ClientConfig(bundle []byte, serverName string) (*tls.Config, error) {
	cert, pool, err := parse(bundle)
	if err != nil {
		return nil, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, ServerName: serverName, RootCAs: pool, Certificates: []tls.Certificate{cert}}, nil
}

// ServerConfig is the TLS 1.3 server configuration of a bundle: it
// presents the server certificate and requires a client certificate the
// bundle's CA signed (the caller adds its own VerifyConnection).
func ServerConfig(bundle []byte) (*tls.Config, error) {
	cert, pool, err := parse(bundle)
	if err != nil {
		return nil, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, Certificates: []tls.Certificate{cert}}, nil
}
