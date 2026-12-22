package observe

import (
	"fmt"
	"path"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/authkeys"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// maxPublicKey bounds a generated public key file read.
const maxPublicKey = 16 << 10

// authKeys reads a user's authorized_keys (with the user's identity) and
// the public halves of the key pairs generated for the user.
func (m *Module) authKeys(c *module.Call) (any, error) {
	p := c.Params.(*api.UserParams)
	if err := validate.UserName(p.User, "user"); err != nil {
		return nil, err
	}
	u, err := m.Directory.User(p.User)
	if err != nil {
		return nil, fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "user", "name": fmt.Sprint(p.User)}, "user %s does not exist", p.User)
	}
	if !strings.HasPrefix(u.Home, "/") {
		return nil, fault.User(fault.SafetyCheck, "err.detail.host.user_has_no_absolute_home_directory", map[string]string{"user": fmt.Sprint(p.User)}, "user %s has no absolute home directory", p.User)
	}
	content, _, err := m.Dropped.ReadKeys(c.Ctx, spi.Cred{UID: u.UID, GID: u.GID}, u.Home)
	if err != nil {
		return nil, err
	}
	res := api.StateAuthKeysResult{Digest: authkeys.Digest(content), Entries: []api.AuthKeyEntry{}, Generated: []api.GeneratedKey{}}
	for _, e := range authkeys.ParseFile(content).Entries() {
		res.Entries = append(res.Entries, api.AuthKeyEntry{Fingerprint: e.Key.Fingerprint, Type: e.Key.Type, Comment: e.Key.Comment, Disabled: e.Disabled})
	}
	dir := path.Join(m.Host.Keys, p.User)
	names, err := m.Files.List(dir)
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		if strings.HasSuffix(n, ".pub") {
			continue
		}
		pub, _, err := m.Files.ReadFile(path.Join(dir, n+".pub"), maxPublicKey)
		if err != nil {
			continue // a pair cut short (its undo removes it)
		}
		if k, err := authkeys.ParseSingle(string(pub)); err == nil {
			res.Generated = append(res.Generated, api.GeneratedKey{Path: path.Join(dir, n), PublicKey: k.Line()})
		}
	}
	return res, nil
}
