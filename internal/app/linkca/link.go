package linkca

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Link is one mutual TLS link's certificate as the host agent keeps it: the
// CTL link's client certificate, or (Server) the remote CLI entry's
// server certificate. Rotate is the only way its certificate changes:
// the hourly renewal (Ensure) and a revocation (the plan of
// cert.channel.revoke, app/plan.LinkCA) both go through it. A rotation
// issues the next generation and revokes the one before at once; the
// holder reads the new bundle for its next connection, and the host agent
// drops a connection still on the revoked certificate at its next frame.
type Link struct {
	CA   *CA
	Name string // api.ChannelCTL, api.ChannelRemote
	File string // the holder's bundle
	GID  int    // the holder account's group (reads the bundle)
	// Server makes a server certificate named ServerName.
	Server     bool
	ServerName string

	mu sync.Mutex // one rotation at a time: renewal and revocation never interleave
}

// Generation is the current certificate's generation.
func (l *Link) Generation() int {
	cur, _ := l.CA.Current(l.Name)
	return cur.Generation
}

// Rotate issues the next certificate when the current one's serial is
// still expect ("" none): otherwise it is a conflict and nothing changes.
// before runs first, under the same lock (a plan records its undo there:
// the record and the bundle as they were); its error stops the rotation.
func (l *Link) Rotate(expect string, before func() error) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.rotate(expect, before)
}

// rotate is Rotate under the lock.
func (l *Link) rotate(expect string, before func() error) error {
	if cur := l.CA.CurrentSerial(l.Name); cur != expect {
		return fault.User(fault.Conflict, "err.detail.cert.link_certificate_changed_serial_expected", map[string]string{"link": fmt.Sprint(l.Name), "serial": fmt.Sprint(cur), "expected": fmt.Sprint(expect)}, "link %s certificate changed (serial %q, expected %q)", l.Name, cur, expect)
	}
	if before != nil {
		if err := before(); err != nil {
			return err
		}
	}
	_, err := l.CA.Issue(l.Name, l.File, l.GID, l.Server, l.ServerName)
	return err
}

// Bundle is the holder's bundle file (a plan backs it up before a
// rotation).
func (l *Link) Bundle() string { return l.File }

// Ensure issues a certificate when the link has none or the current one
// is within Renew (a server's: EntryRenew) of expiring.
func (l *Link) Ensure() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	cur, ok := l.CA.Current(l.Name)
	renew := Renew
	if l.Server {
		renew = EntryRenew
	}
	if ok && time.Unix(cur.NotAfter, 0).Sub(l.CA.Clock.Now()) > renew {
		return nil
	}
	return l.rotate(cur.Serial, nil)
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
