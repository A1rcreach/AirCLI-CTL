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

// CertAuthority is the host agent's link CA as the plans need it
// (app/linkca).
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

// LinkRotator is the CTL link's certificate (app/linkca.Link): Rotate is
// the one entry the hourly renewal shares, so a revocation never
// interleaves with a renewal.
type LinkRotator interface {
	// Rotate issues the next certificate (a fresh key, only in the new
	// bundle) when the current serial is still expect, running before
	// first under the same lock; the one before is revoked.
	Rotate(expect string, before func() error) error
	// Bundle is the holder's bundle file.
	Bundle() string
}

// LinkCA is the machine module of the link CA's certificates. Targets:
//
//   - remote/<name>: linkca.issue signs a remote host's certificate
//     request (the payload; the key never leaves that host) and revokes
//     the certificates before it; linkca.revoke revokes the current one.
//   - ctl (the CTL link, only when it is configured): linkca.issue takes
//     no payload, revokes the current certificate and issues the next one
//     with a fresh key in the same step (cert.channel.revoke); linkca.revoke
//     is refused, it would cut the CTL link off.
//
// Expect is the serial of the current certificate as the control service saw
// it ("" none). Every step records its undo (the record file, and for
// ctl the bundle, as they were) first, so a failed or crashed plan
// leaves both unchanged. Without a link CA every step is refused.
type LinkCA struct {
	CA CertAuthority
	// CTL is the CTL link's certificate (nil: the TCP link is not
	// configured, and a ctl target is refused).
	CTL LinkRotator
}

func (l *LinkCA) Intents() []api.Intent {
	return []api.Intent{api.IntentLinkCAIssue, api.IntentLinkCARevoke}
}

func remoteTarget(t string) (string, error) {
	name, ok := strings.CutPrefix(t, api.ChannelRemotePrefix)
	if !ok || !api.RemoteName.MatchString(name) {
		return "", fault.User(fault.Invalid, "err.detail.plan.linkca_target", map[string]string{"ctl": api.ChannelCTL}, "the target must be %s or remote/<name> (lower-case letters, digits and -)", api.ChannelCTL)
	}
	return name, nil
}

// Check: a link CA; for ctl a configured CTL link, linkca.issue and no
// payload; for remote/<name> and linkca.issue a valid ECDSA P-256
// certificate request.
func (l *LinkCA) Check(s api.Step) error {
	if l.CA == nil {
		return fault.User(fault.Invalid, "err.detail.plan.linkca_missing", map[string]string{"intent": string(s.Intent)}, "%s: no link CA (neither the TCP link nor a mutual_tls remote CLI entry)", s.Intent)
	}
	if s.Target == api.ChannelCTL {
		switch {
		case l.CTL == nil:
			return fault.User(fault.Invalid, "err.detail.plan.linkca_ctl_unconfigured", map[string]string{"intent": string(s.Intent)}, "%s: the CTL link is not configured (web.channel is not tcp)", s.Intent)
		case s.Intent != api.IntentLinkCAIssue:
			return fault.User(fault.Invalid, "err.detail.plan.linkca_ctl_revoke", map[string]string{"intent": string(s.Intent)}, "%s: the CTL link's certificate is only revoked by issuing the next one (linkca.issue)", s.Intent)
		case len(s.Payload) != 0:
			return fault.User(fault.Invalid, "err.detail.plan.linkca_ctl_payload", nil, "linkca.issue: the CTL link takes no payload (the host agent makes the key)")
		}
		return nil
	}
	if _, err := remoteTarget(s.Target); err != nil {
		return err
	}
	switch s.Intent {
	case api.IntentLinkCAIssue:
		var p api.LinkCAIssue
		if err := decodeStrict(s.Payload, &p); err != nil {
			return fault.User(fault.Invalid, "err.detail.plan.linkca_issue_malformed", nil, "linkca.issue: payload is malformed")
		}
		if err := l.CA.CheckRequest(p.CSR); err != nil {
			if _, _, ok := fault.UserText(err); ok {
				return err
			}
			return fault.User(fault.Invalid, "err.detail.plan.linkca_csr", nil, "linkca.issue: certificate request: %v", err)
		}
	default:
		if len(s.Payload) != 0 {
			return fault.User(fault.Invalid, "err.detail.plan.intent_no_payload", map[string]string{"intent": string(s.Intent)}, "linkca.revoke takes no payload")
		}
	}
	return nil
}

// Run compares the current serial with the plan's, records the undo and
// signs, revokes or (ctl) rotates.
func (l *LinkCA) Run(ctx context.Context, op *journal.Op, s api.Step) ([]machine.Owned, error) {
	if s.Target == api.ChannelCTL {
		if l.CTL == nil {
			return nil, fault.User(fault.Unsupported, "err.detail.plan.ctl_link_configured", nil, "the CTL link is not configured")
		}
		return nil, l.CTL.Rotate(s.Expect, func() error {
			return backup(ctx, op, l.CA.IssuedPath(), l.CTL.Bundle())
		})
	}
	name, err := remoteTarget(s.Target)
	if err != nil {
		return nil, err
	}
	if cur := l.CA.CurrentSerial(s.Target); cur != s.Expect {
		return nil, fault.User(fault.Conflict, "err.detail.plan.remote_certificate_changed_since_the_pla", map[string]string{"certificate": fmt.Sprint(name), "serial": fmt.Sprint(cur), "expected": fmt.Sprint(s.Expect)}, "remote certificate %s changed since the plan was made (serial %q, expected %q)", name, cur, s.Expect)
	}
	if err := backup(ctx, op, l.CA.IssuedPath()); err != nil {
		return nil, err
	}
	if s.Intent == api.IntentLinkCAIssue {
		var p api.LinkCAIssue
		if err := decodeStrict(s.Payload, &p); err != nil {
			return nil, fault.User(fault.Invalid, "err.detail.plan.linkca_issue_malformed", nil, "linkca.issue: payload is malformed")
		}
		return nil, l.CA.SignRemote(name, p.CSR)
	}
	ok, err := l.CA.Revoke(s.Target)
	if err == nil && !ok {
		err = fault.User(fault.NotFound, "err.detail.cert.remote_certificate_current_certificate", map[string]string{"certificate": fmt.Sprint(name)}, "remote certificate %s has no current certificate", name)
	}
	return nil, err
}

// backup records the undo of each file (put back as it was) before it
// is written.
func backup(ctx context.Context, op *journal.Op, files ...string) error {
	for _, f := range files {
		restore, err := op.BackupFile(f)
		if err != nil {
			return err
		}
		if err := op.Undo(ctx, restore); err != nil {
			return err
		}
	}
	return nil
}

// RegisterCompensators: the undo uses the journal's file steps only.
func (l *LinkCA) RegisterCompensators(*journal.Journal) {}
