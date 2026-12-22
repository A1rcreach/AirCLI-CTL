package plan

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// Credentials is the machine module of sealed credentials: cred.seal
// draws a random value (ids.IDs.Secret: crypto/rand), seals it with systemd-creds at once
// and writes the ciphertext to the file the layout derives from the
// target (<root>/.airctl/secrets/creds/<owner>/<name>.cred). The value exists only in
// the host agent's memory between the draw and the seal; the ledger, the
// step result and the expect check see only the ciphertext's sha256.
type Credentials struct {
	Creds  spi.Creds
	Files  spi.Files
	Layout layout.Layout
	IDs    ids.IDs
}

// credPart is one part of a cred.seal target.
var credPart = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// maxCredFile bounds a credential file read for the expect check.
const maxCredFile = 64 << 10

func (c *Credentials) Intents() []api.Intent { return []api.Intent{api.IntentCredSeal} }

// target splits <owner>/<name>.
func credTarget(t string) (owner, name string, err error) {
	owner, name, ok := strings.Cut(t, "/")
	if !ok || !credPart.MatchString(owner) || !credPart.MatchString(name) {
		return "", "", fault.User(fault.Invalid, "err.detail.plan.cred_seal_target", nil, "cred.seal: target must be <owner>/<name> (lower-case letters, digits and -)")
	}
	return owner, name, nil
}

// Check: a valid target and a generate source of 16..64 bytes.
func (c *Credentials) Check(s api.Step) error {
	if _, _, err := credTarget(s.Target); err != nil {
		return err
	}
	var p api.CredSeal
	if err := decodeStrict(s.Payload, &p); err != nil {
		return fault.User(fault.Invalid, "err.detail.plan.cred_seal_malformed", nil, "cred.seal: payload is malformed")
	}
	if p.Generate == nil {
		return fault.User(fault.Invalid, "err.detail.plan.cred_seal_generate", nil, "cred.seal: the payload needs a source (generate)")
	}
	if p.Generate.Bytes < api.CredGenerateMin || p.Generate.Bytes > api.CredGenerateMax {
		return fault.User(fault.Invalid, "err.detail.plan.cred_seal_bytes", map[string]string{"min": fmt.Sprint(api.CredGenerateMin), "max": fmt.Sprint(api.CredGenerateMax)}, "cred.seal: generate takes %d..%d bytes", api.CredGenerateMin, api.CredGenerateMax)
	}
	return nil
}

// Run checks the expected ciphertext, records the undo (the replaced
// ciphertext, or the removal of the new file and of the directories it
// made), then draws, seals and writes.
func (c *Credentials) Run(ctx context.Context, op *journal.Op, s api.Step) ([]machine.Owned, error) {
	owner, name, err := credTarget(s.Target)
	if err != nil {
		return nil, err
	}
	var p api.CredSeal
	if err := decodeStrict(s.Payload, &p); err != nil {
		return nil, fault.User(fault.Invalid, "err.detail.plan.cred_seal_malformed", nil, "cred.seal: payload is malformed")
	}
	f := c.Layout.CredFile(owner, name)
	digest := ""
	if ok, err := c.Files.Exists(f); err != nil {
		return nil, err
	} else if ok {
		cur, _, err := c.Files.ReadFile(f, maxCredFile)
		if err != nil {
			return nil, err
		}
		digest = sha256hex.Sum(cur)
	}
	if digest != s.Expect {
		return nil, fault.User(fault.Conflict, "err.detail.plan.credential_changed_since_plan_made_sha256", map[string]string{"credential": fmt.Sprint(s.Target), "digest": fmt.Sprint(short(digest)), "expected": fmt.Sprint(short(s.Expect))}, "credential %s changed since the plan was made (sha256 %q, expected %q)", s.Target, short(digest), short(s.Expect))
	}
	var created []string
	for _, d := range []string{c.Layout.Creds(), path.Dir(f)} {
		ok, err := c.Files.Exists(d)
		if err != nil {
			return nil, err
		}
		if !ok {
			created = append([]string{d}, created...) // deepest first
		}
	}
	if len(created) > 0 {
		if err := op.Undo(ctx, journal.RemoveDirs(created)); err != nil {
			return nil, err
		}
	}
	for _, d := range []string{c.Layout.Creds(), path.Dir(f)} {
		if err := c.Files.EnsureDir(d, layout.PrivateDirMode, 0, 0); err != nil {
			return nil, err
		}
	}
	restore, err := op.BackupFile(f)
	if err != nil {
		return nil, err
	}
	if err := op.Undo(ctx, restore); err != nil {
		return nil, err
	}
	cipher, err := c.seal(ctx, p.Generate.Bytes)
	if err != nil {
		return nil, fault.User(fault.ServiceFailed, "err.detail.plan.seal_credential", map[string]string{"credential": s.Target}, "seal credential %s: %v", s.Target, err)
	}
	if err := c.Files.WriteFile(f, cipher, layout.PrivateFileMode, 0, 0); err != nil {
		return nil, err
	}
	if err := c.Creds.Check(ctx, cipher); err != nil {
		return nil, fault.User(fault.ServiceFailed, "err.detail.plan.credential_does_not_decrypt", map[string]string{"credential": s.Target}, "credential %s does not decrypt: %v", s.Target, err)
	}
	return []machine.Owned{machine.Wrote(machine.KindCredFile, f, "", cipher)}, nil
}

// seal draws n random bytes and seals them; the value is cleared before
// returning.
func (c *Credentials) seal(ctx context.Context, n int) ([]byte, error) {
	v := c.IDs.Secret(n)
	defer clear(v)
	return c.Creds.Encrypt(ctx, v)
}

// RegisterCompensators: the undo uses the journal's file steps only.
func (c *Credentials) RegisterCompensators(*journal.Journal) {}
