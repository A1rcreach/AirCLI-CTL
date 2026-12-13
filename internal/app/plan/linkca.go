package plan

import (
	"context"
	"fmt"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// CertAuthority is the daemon's link CA as the remote CLI certificates
// need it (app/linkca).
type CertAuthority interface {
	// IssuedPath is the record of issued certificates (the undo restores it).
	IssuedPath() string
	// CurrentSerial is the serial of link's current certificate ("" none).
	CurrentSerial(link string) string
	// CheckRequest checks a certificate request: its signature verifies
	// and its key is ECDSA P-256.
	CheckRequest(csr string) error
	SignRemote(name, csr string) error
	Revoke(link string) (bool, error)
}

// LinkCA is the machine module of remote CLI certificates: linkca.issue
// signs a remote host's certificate request (the key never leaves that
// host) and revokes the certificates before it; linkca.revoke revokes the
// current one. The target is remote/<name>; Expect is the serial of the
// current certificate as the CTL service saw it ("" none). Both record
// the undo (the record file as it was) first, so a failed or crashed plan
// leaves the record unchanged. Without a link CA (no mutual_tls in the
// configuration) every step is refused.
type LinkCA struct {
	CA CertAuthority
}

func (l *LinkCA) Intents() []api.Intent {
	return []api.Intent{api.IntentLinkCAIssue, api.IntentLinkCARevoke}
}

func remoteTarget(t string) (string, error) {
	name, ok := strings.CutPrefix(t, "remote/")
	if !ok || !api.RemoteName.MatchString(name) {
		return "", fmt.Errorf("the target must be remote/<name> (lower-case letters, digits and -)")
	}
	return name, nil
}

// Check: a link CA, a remote target and, for linkca.issue, a valid ECDSA
// P-256 certificate request.
func (l *LinkCA) Check(s api.Step) error {
	if l.CA == nil {
		return fmt.Errorf("%s: the remote CLI entry is not mutual_tls (remote_cli.trust)", s.Intent)
	}
	if _, err := remoteTarget(s.Target); err != nil {
		return fmt.Errorf("%s: %v", s.Intent, err)
	}
	switch s.Intent {
	case api.IntentLinkCAIssue:
		var p api.LinkCAIssue
		if err := decodeStrict(s.Payload, &p); err != nil {
			return fmt.Errorf("linkca.issue: payload is malformed")
		}
		if err := l.CA.CheckRequest(p.CSR); err != nil {
			return fmt.Errorf("linkca.issue: certificate request: %v", err)
		}
	default:
		if len(s.Payload) != 0 {
			return fmt.Errorf("linkca.revoke takes no payload")
		}
	}
	return nil
}

// Run compares the current serial with the plan's, records the undo and
// signs or revokes.
func (l *LinkCA) Run(ctx context.Context, op *journal.Op, s api.Step) ([]machine.Owned, error) {
	name, err := remoteTarget(s.Target)
	if err != nil {
		return nil, err
	}
	if cur := l.CA.CurrentSerial(s.Target); cur != s.Expect {
		return nil, fault.New(fault.Conflict, "remote certificate %s changed since the plan was made (serial %q, expected %q)", name, cur, s.Expect)
	}
	restore, err := op.BackupFile(l.CA.IssuedPath())
	if err != nil {
		return nil, err
	}
	if err := op.Undo(ctx, restore); err != nil {
		return nil, err
	}
	if s.Intent == api.IntentLinkCAIssue {
		var p api.LinkCAIssue
		if err := decodeStrict(s.Payload, &p); err != nil {
			return nil, fmt.Errorf("linkca.issue: payload is malformed")
		}
		return nil, l.CA.SignRemote(name, p.CSR)
	}
	ok, err := l.CA.Revoke(s.Target)
	if err == nil && !ok {
		err = fault.New(fault.NotFound, "remote certificate %s has no current certificate", name)
	}
	return nil, err
}

// RegisterCompensators: the undo uses the journal's file steps only.
func (l *LinkCA) RegisterCompensators(*journal.Journal) {}
