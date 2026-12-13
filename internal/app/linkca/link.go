package linkca

import (
	"context"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Link is one mutual TLS link's certificate as port.LinkKeys: the CTL
// link's client certificate, or (Server) the remote CLI entry's server
// certificate. The version is the certificate's generation, a rotation
// issues the next one (the previous is revoked at once; established
// connections stay, the holder reads the new bundle for its next
// connection).
type Link struct {
	CA   *CA
	Name string // api.LinkCTL, api.LinkRemote
	File string // the holder's bundle
	GID  int    // the holder account's group (reads the bundle)
	// Server makes a server certificate named ServerName.
	Server     bool
	ServerName string
}

var _ port.LinkKeys = (*Link)(nil)

// Status reports the current generation.
func (l *Link) Status() port.LinkStatus {
	cur, _ := l.CA.Current(l.Name)
	return port.LinkStatus{Current: cur.Generation}
}

// FileVersion is the current generation.
func (l *Link) FileVersion() (int, error) {
	cur, _ := l.CA.Current(l.Name)
	return cur.Generation, nil
}

// Rotate issues the next generation.
func (l *Link) Rotate() (int, error) {
	i, err := l.CA.Issue(l.Name, l.File, l.GID, l.Server, l.ServerName)
	return i.Generation, err
}

// Ensure issues a certificate when the link has none or the current one
// is within Renew (a server's: EntryRenew) of expiring.
func (l *Link) Ensure() error {
	cur, ok := l.CA.Current(l.Name)
	renew := Renew
	if l.Server {
		renew = EntryRenew
	}
	if ok && time.Unix(cur.NotAfter, 0).Sub(l.CA.Clock.Now()) > renew {
		return nil
	}
	_, err := l.Rotate()
	return err
}

// Renewals runs Ensure every hour until ctx ends, reporting failures.
func (l *Link) Renewals(ctx context.Context, report func(error)) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := l.Ensure(); err != nil {
				report(err)
			}
		}
	}
}
