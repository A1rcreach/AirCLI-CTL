package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/spf13/cobra"
)

// certCmd is the certificate module: the remote CLI certificates of the
// mutual TLS remote CLI entry.
func (e *env) certCmd() *cobra.Command {
	var keyFile string
	request := &cobra.Command{Use: "request", Short: "on the remote host: make (or reuse) your private key and print a certificate request for an administrator", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if keyFile == "" {
				return usagef("request needs --key FILE")
			}
			csr, err := certRequest(keyFile)
			if err != nil {
				return err
			}
			_, err = e.out.Write(csr)
			return err
		}}
	request.Flags().StringVar(&keyFile, "key", "", "your private key file (made with mode 0600 if absent; it never leaves this host)")
	list := &cobra.Command{Use: "list", Short: "remote CLI certificates (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.ChannelCertsResult
			return e.call(api.OpCertRemoteCLIList, api.Empty{}, &r, func() { e.printChannelCerts(r) })
		}}
	var csrFile, out string
	issue := e.yesFlag(&cobra.Command{Use: "issue NAME", Short: "sign a remote host's certificate request with the internal CA; the one before is revoked (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			if csrFile == "" {
				return usagef("issue needs --csr FILE")
			}
			csr, err := os.ReadFile(csrFile)
			if err != nil {
				return err
			}
			if err := e.confirm(fmt.Sprintf("issue remote certificate %s (any certificate of %s before it is revoked)?", a[0], a[0])); err != nil {
				return err
			}
			var r api.CertRemoteIssueResult
			return e.call(api.OpCertRemoteCLIIssue, api.CertRemoteIssueParams{Name: a[0], CSR: string(csr)}, &r, func() {
				if out != "" {
					if err := os.WriteFile(out, []byte(r.Cert.Certificate), 0o644); err != nil {
						fmt.Fprintln(e.out, "write", out+":", err)
						return
					}
					fmt.Fprintf(e.out, "certificate %s (serial %s) written to %s\n", strings.TrimPrefix(r.Cert.Channel, api.ChannelRemotePrefix), r.Cert.Serial, out)
					return
				}
				fmt.Fprint(e.out, r.Cert.Certificate)
			})
		}})
	issue.Flags().StringVar(&csrFile, "csr", "", "the certificate request (from airctl cert remote-cli request)")
	issue.Flags().StringVar(&out, "out", "", "write the certificate (and the CA certificate) to this file instead of stdout")
	var reason string
	revoke := e.yesFlag(&cobra.Command{Use: "revoke NAME", Short: "revoke a remote host's current certificate (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			if reason == "" {
				return usagef("revoke needs --reason TEXT")
			}
			return e.write(api.OpCertRemoteCLIRevoke, api.CertRemoteRevokeParams{Name: a[0], Reason: reason}, fmt.Sprintf("revoke remote certificate %s? Its next request is refused.", a[0]))
		}})
	revoke.Flags().StringVar(&reason, "reason", "", "why (1 to 200 characters, kept in the audit and the event)")
	return group("cert", "certificates", e.certImportCmd(), e.certACMECmd(), e.certListCmd(), e.certShowCmd(), e.certDeleteCmd(),
		e.certLinkCmd(),
		group("remote-cli", "remote CLI client certificates (the mutual TLS remote CLI entry)", request, list, issue, revoke))
}

// certLinkCmd is the internal channel's client certificate: list it, or revoke it
// (the host agent issues the next one in the same step).
func (e *env) certLinkCmd() *cobra.Command {
	list := &cobra.Command{Use: "list", Short: "the internal channel certificates (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.ChannelCertsResult
			return e.call(api.OpCertChannelList, api.Empty{}, &r, func() { e.printChannelCerts(r) })
		}}
	var serial, reason string
	revoke := e.yesFlag(&cobra.Command{Use: "revoke CHANNEL", Short: "revoke the internal channel's current certificate; the host agent issues the next one at once (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			if serial == "" || reason == "" {
				return usagef("revoke needs --serial HEX and --reason TEXT")
			}
			if err := e.confirm(fmt.Sprintf("revoke internal channel certificate %s (serial %s)? The host agent issues the next one; a connection still using it is dropped at its next request.", a[0], serial)); err != nil {
				return err
			}
			var r api.CertChannelRevokeResult
			return e.call(api.OpCertChannelRevoke, api.CertChannelRevokeParams{Channel: a[0], Serial: serial, Reason: reason}, &r, func() {
				fmt.Fprintf(e.out, "revoked %s gen %d %s; current gen %d %s (fingerprint %s), op %s\n", r.Revoked.Channel, r.Revoked.Generation, r.Revoked.Serial,
					r.Current.Generation, r.Current.Serial, r.Current.Fingerprint, r.OpID)
			})
		}})
	revoke.Flags().StringVar(&serial, "serial", "", "the serial to revoke (lower-case hex, from cert channel list); a renewal in between is a conflict")
	revoke.Flags().StringVar(&reason, "reason", "", "why (1 to 200 characters, kept in the audit and the event)")
	return group("channel", "the internal channel certificates (control service to host agent)", list, revoke)
}

// printChannelCerts prints link CA certificates, one per line.
func (e *env) printChannelCerts(r api.ChannelCertsResult) {
	for _, c := range r.Certs {
		state := "current"
		if c.RevokedAt != 0 {
			state = "revoked " + time.Unix(c.RevokedAt, 0).UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(e.out, "%-24s gen %-3d %s  until %s  %s  sha256:%s\n", strings.TrimPrefix(c.Channel, api.ChannelRemotePrefix), c.Generation, c.Serial,
			time.Unix(c.NotAfter, 0).UTC().Format(time.RFC3339), state, c.Fingerprint)
	}
}

// certImportCmd imports a site certificate: the chain is public, the key
// file must be the caller's (mode 0600 at most) and goes to the host agent
// only.
func (e *env) certImportCmd() *cobra.Command {
	var chainFile, keyFile string
	c := e.yesFlag(&cobra.Command{Use: "import NAME", Short: "import a site certificate and its private key; the key goes to the host agent only (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			if chainFile == "" || keyFile == "" {
				return usagef("import needs --chain FILE and --key FILE")
			}
			chain, err := os.ReadFile(chainFile)
			if err != nil {
				return err
			}
			key, err := readPrivateFile(keyFile)
			if err != nil {
				return err
			}
			defer clear(key)
			if err := e.confirm(fmt.Sprintf("import site certificate %s (replaces its key and chain if present)?", a[0])); err != nil {
				return err
			}
			var r api.CertResult
			return e.call(api.OpCertImport, api.CertImportParams{Name: a[0], Chain: string(chain), Key: key}, &r, func() {
				fmt.Fprintf(e.out, "certificate %s imported: %s, until %s\n", r.Cert.Name, strings.Join(r.Cert.Domains, " "), time.Unix(r.Cert.NotAfter, 0).UTC().Format(time.RFC3339))
			})
		}})
	c.Flags().StringVar(&chainFile, "chain", "", "the PEM certificate chain, leaf first")
	c.Flags().StringVar(&keyFile, "key", "", "the PEM private key (your file, mode 0600 at most)")
	return c
}

// certACMECmd orders a site certificate from the configured ACME
// directory; the key is made and kept by the host agent.
func (e *env) certACMECmd() *cobra.Command {
	var domains []string
	c := e.yesFlag(&cobra.Command{Use: "acme NAME", Short: "order a site certificate from the configured ACME directory; the host agent makes and keeps the key (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			if len(domains) == 0 {
				return usagef("acme needs --domain (repeatable)")
			}
			if err := e.confirm(fmt.Sprintf("order site certificate %s for %s?", a[0], strings.Join(domains, " "))); err != nil {
				return err
			}
			var r api.CertResult
			return e.call(api.OpCertACME, api.CertACMEParams{Name: a[0], Domains: domains}, &r, func() {
				fmt.Fprintf(e.out, "certificate %s issued: %s, until %s\n", r.Cert.Name, strings.Join(r.Cert.Domains, " "), time.Unix(r.Cert.NotAfter, 0).UTC().Format(time.RFC3339))
			})
		}})
	c.Flags().StringArrayVar(&domains, "domain", nil, "a name of the certificate (repeatable; the first is the subject)")
	return c
}

func (e *env) certListCmd() *cobra.Command {
	return &cobra.Command{Use: "list", Short: "site certificates", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.CertListResult
			return e.call(api.OpCertList, api.Empty{}, &r, func() {
				for _, c := range r.Certs {
					fmt.Fprintf(e.out, "%-27s %-6s until %s  %s\n", c.Name, c.Source, time.Unix(c.NotAfter, 0).UTC().Format(time.RFC3339), strings.Join(c.Domains, " "))
				}
			})
		}}
}

func (e *env) certShowCmd() *cobra.Command {
	return &cobra.Command{Use: "show NAME", Short: "a site certificate with its chain", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var c api.SiteCert
			return e.call(api.OpCertShow, api.NameParams{Name: a[0]}, &c, func() {
				fmt.Fprintf(e.out, "name:        %s\nsource:      %s\ndomains:     %s\nissuer:      %s\nvalid:       %s .. %s\nfingerprint: %s\n%s",
					c.Name, c.Source, strings.Join(c.Domains, " "), c.Issuer,
					time.Unix(c.NotBefore, 0).UTC().Format(time.RFC3339), time.Unix(c.NotAfter, 0).UTC().Format(time.RFC3339), c.Fingerprint, c.Chain)
			})
		}}
}

func (e *env) certDeleteCmd() *cobra.Command {
	return e.yesFlag(&cobra.Command{Use: "delete NAME", Short: "delete a site certificate no gateway site uses (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpCertDelete, api.NameParams{Name: a[0]}, fmt.Sprintf("delete site certificate %s and its key?", a[0]))
		}})
}

// readPrivateFile reads a private key file that must be the caller's: a
// regular file (not a symbolic link), mode 0600 at most.
func readPrivateFile(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 || !ok || st.Uid != uint32(os.Getuid()) {
		return nil, fmt.Errorf("%s: a private key file must be yours, a regular file, mode 0600 at most", path)
	}
	return os.ReadFile(path)
}

// certRequest makes the ECDSA P-256 key in path (mode 0600, created
// exclusively) unless it is there, and returns a PEM certificate request
// signed with it. The key is never printed.
func certRequest(path string) ([]byte, error) {
	der, err := readOwnKey(path)
	if errors.Is(err, fs.ErrNotExist) {
		k, gerr := ecdsa.GenerateKey(elliptic.P256(), nil)
		if gerr != nil {
			return nil, gerr
		}
		if der, err = x509.MarshalECPrivateKey(k); err != nil {
			return nil, err
		}
		f, oerr := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if oerr != nil {
			return nil, oerr
		}
		_, werr := f.Write(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			return nil, werr
		}
	} else if err != nil {
		return nil, err
	}
	defer clear(der)
	k, err := x509.ParseECPrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	csr, err := x509.CreateCertificateRequest(nil, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "airctl remote"}}, k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}), nil
}

// readOwnKey reads a private key file (one EC PRIVATE KEY block) that
// must be the caller's, mode 0600 at most and not a symbolic link.
func readOwnKey(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 || !ok || st.Uid != uint32(os.Getuid()) {
		return nil, fmt.Errorf("%s: a private key file must be yours, a regular file, mode 0600 at most", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	b, _ := pem.Decode(raw)
	if b == nil || b.Type != "EC PRIVATE KEY" {
		return nil, fmt.Errorf("%s: want one PEM EC PRIVATE KEY", path)
	}
	return append([]byte(nil), b.Bytes...), nil
}
