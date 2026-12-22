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
	"strconv"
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
				return usagek("cli.usage.cert_request", nil)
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
				return usagek("cli.usage.cert_issue", nil)
			}
			csr, err := os.ReadFile(csrFile)
			if err != nil {
				return err
			}
			if err := e.confirm("cli.confirm.cert.remote.issue", map[string]string{"name": a[0]}); err != nil {
				return err
			}
			var r api.CertRemoteIssueResult
			return e.call(api.OpCertRemoteCLIIssue, api.CertRemoteIssueParams{Name: a[0], CSR: string(csr)}, &r, func() {
				if out != "" {
					if err := os.WriteFile(out, []byte(r.Cert.Certificate), 0o644); err != nil {
						e.say("cli.status.cert.write_failed", map[string]string{"path": out})
						return
					}
					e.say("cli.status.cert.remote.written", map[string]string{"name": strings.TrimPrefix(r.Cert.Channel, api.ChannelRemotePrefix), "serial": r.Cert.Serial, "path": out})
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
				return usagek("cli.usage.cert_revoke_reason", nil)
			}
			return e.write(api.OpCertRemoteCLIRevoke, api.CertRemoteRevokeParams{Name: a[0], Reason: reason}, "cli.confirm.cert.remote.revoke", map[string]string{"name": a[0]})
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
				return usagek("cli.usage.cert_revoke", nil)
			}
			if err := e.confirm("cli.confirm.cert.channel.revoke", map[string]string{"channel": a[0], "serial": serial}); err != nil {
				return err
			}
			var r api.CertChannelRevokeResult
			return e.call(api.OpCertChannelRevoke, api.CertChannelRevokeParams{Channel: a[0], Serial: serial, Reason: reason}, &r, func() {
				e.say("cli.status.cert.channel.revoked", map[string]string{"channel": r.Revoked.Channel, "generation": strconv.FormatInt(int64(r.Revoked.Generation), 10), "serial": r.Revoked.Serial, "current": strconv.FormatInt(int64(r.Current.Generation), 10), "next": r.Current.Serial, "fingerprint": r.Current.Fingerprint, "op": r.OpID})
			})
		}})
	revoke.Flags().StringVar(&serial, "serial", "", "the serial to revoke (lower-case hex, from cert channel list); a renewal in between is a conflict")
	revoke.Flags().StringVar(&reason, "reason", "", "why (1 to 200 characters, kept in the audit and the event)")
	return group("channel", "the internal channel certificates (control service to host agent)", list, revoke)
}

// printChannelCerts prints link CA certificates, one per line.
func (e *env) printChannelCerts(r api.ChannelCertsResult) {
	for _, c := range r.Certs {
		state := e.cat.T("cli.status.cert.channel.current", nil)
		if c.RevokedAt != 0 {
			state = e.cat.T("cli.status.cert.channel.revoked_at", map[string]string{"at": time.Unix(c.RevokedAt, 0).UTC().Format(time.RFC3339)})
		}
		e.say("cli.status.cert.channel.line", map[string]string{"channel": strings.TrimPrefix(c.Channel, api.ChannelRemotePrefix), "generation": strconv.Itoa(c.Generation), "serial": c.Serial, "until": time.Unix(c.NotAfter, 0).UTC().Format(time.RFC3339), "state": state, "fingerprint": c.Fingerprint})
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
				return usagek("cli.usage.cert_import", nil)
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
			if err := e.confirm("cli.confirm.cert.import", map[string]string{"name": a[0]}); err != nil {
				return err
			}
			var r api.CertResult
			return e.call(api.OpCertImport, api.CertImportParams{Name: a[0], Chain: string(chain), Key: key}, &r, func() {
				e.say("cli.status.cert.imported", map[string]string{"name": r.Cert.Name, "domains": strings.Join(r.Cert.Domains, " "), "until": time.Unix(r.Cert.NotAfter, 0).UTC().Format(time.RFC3339)})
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
				return usagek("cli.usage.cert_acme", nil)
			}
			if err := e.confirm("cli.confirm.cert.acme", map[string]string{"name": a[0], "domains": strings.Join(domains, " ")}); err != nil {
				return err
			}
			var r api.CertResult
			return e.call(api.OpCertACME, api.CertACMEParams{Name: a[0], Domains: domains}, &r, func() {
				e.say("cli.status.cert.issued", map[string]string{"name": r.Cert.Name, "domains": strings.Join(r.Cert.Domains, " "), "until": time.Unix(r.Cert.NotAfter, 0).UTC().Format(time.RFC3339)})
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
					e.say("cli.status.cert.list", map[string]string{"name": c.Name, "source": c.Source, "until": time.Unix(c.NotAfter, 0).UTC().Format(time.RFC3339), "domains": strings.Join(c.Domains, " ")})
				}
			})
		}}
}

func (e *env) certShowCmd() *cobra.Command {
	return &cobra.Command{Use: "show NAME", Short: "a site certificate with its chain", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var c api.SiteCert
			return e.call(api.OpCertShow, api.NameParams{Name: a[0]}, &c, func() {
				e.say("cli.status.cert.show", map[string]string{"name": c.Name, "source": c.Source, "domains": strings.Join(c.Domains, " "), "issuer": c.Issuer, "from": time.Unix(c.NotBefore, 0).UTC().Format(time.RFC3339), "until": time.Unix(c.NotAfter, 0).UTC().Format(time.RFC3339), "fingerprint": c.Fingerprint, "chain": c.Chain})
			})
		}}
}

func (e *env) certDeleteCmd() *cobra.Command {
	return e.yesFlag(&cobra.Command{Use: "delete NAME", Short: "delete a site certificate no gateway site uses (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpCertDelete, api.NameParams{Name: a[0]}, "cli.confirm.cert.delete", map[string]string{"name": a[0]})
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
		return nil, usagek("cli.usage.private_key_file", map[string]string{"path": path})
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
		return nil, usagek("cli.usage.file_detail", map[string]string{"file": path})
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
		return nil, usagek("cli.usage.private_key_file", map[string]string{"path": path})
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	b, _ := pem.Decode(raw)
	if b == nil || b.Type != "EC PRIVATE KEY" {
		return nil, usagek("cli.usage.private_key_pem", map[string]string{"path": path})
	}
	return append([]byte(nil), b.Bytes...), nil
}
