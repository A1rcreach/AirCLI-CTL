package sshkey

import (
	"encoding/json"
	"fmt"
	"path"
	"slices"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/authkeys"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

func (m *Module) add(c module.TypedCall[api.SSHKeyAddParams]) (any, error) {
	p := c.Params
	if err := m.target(c.Ctx, p.User); err != nil {
		return nil, err
	}
	k, err := authkeys.ParseSingle(p.PublicKey)
	if err != nil {
		return nil, err
	}
	if p.Name != "" {
		if err := validate.Label(p.Name, "name"); err != nil {
			return nil, err
		}
	}
	l, err := m.live(c.Ctx, p.User)
	if err != nil {
		return nil, err
	}
	if l.has(k.Fingerprint) {
		return nil, fault.User(fault.Conflict, "err.detail.host.key_already_s_authorized_keys", map[string]string{"key": fmt.Sprint(k.Fingerprint), "value": fmt.Sprint(p.User)}, "key %s is already in %s's authorized_keys", k.Fingerprint, p.User)
	}
	now := m.Env.Now().Unix()
	ch := change{Put: []port.SSHKey{{User: p.User, Fingerprint: k.Fingerprint, Name: p.Name, PublicKey: k.Line(), Status: port.KeyActive,
		AddedBy: port.KeyAddedByAirctl, CreatedAt: now, UpdatedAt: now}}, Event: api.EventSSHKeyAdded, Subject: p.User, Data: k.Fingerprint}
	st, err := m.commit(c.Call, ch, p.User, apply(p.User, l, api.SSHKeysDelta{Add: []string{k.Line()}}))
	if err != nil {
		return nil, err
	}
	return api.OpResult{OpID: st.OpID, Text: api.Result("result.sshkey.added", "fingerprint", k.Fingerprint, "user", p.User)}, nil
}

func (m *Module) toggle(which api.Op) func(module.TypedCall[api.SSHKeyRefParams]) (any, error) {
	return func(c module.TypedCall[api.SSHKeyRefParams]) (any, error) {
		p := c.Params
		if err := m.target(c.Ctx, p.User); err != nil {
			return nil, err
		}
		rec, err := m.managedKey(c.Ctx, p.User, p.Fingerprint)
		if err != nil {
			return nil, err
		}
		l, err := m.live(c.Ctx, p.User)
		if err != nil {
			return nil, err
		}
		fp, user := p.Fingerprint, p.User
		var d api.SSHKeysDelta
		var status, event string
		switch which {
		case api.OpSSHKeyEnable:
			if !l.has(fp) || l.isActive(fp) {
				return nil, fault.User(fault.Conflict, "err.detail.host.key_is_not_disabled", map[string]string{"key": fmt.Sprint(fp)}, "key %s is not disabled", fp)
			}
			d.Enable, status, event = []string{fp}, port.KeyActive, api.EventSSHKeyEnabled
		case api.OpSSHKeyDisable:
			if !l.isActive(fp) {
				return nil, fault.User(fault.Conflict, "err.detail.host.key_is_not_active", map[string]string{"key": fmt.Sprint(fp)}, "key %s is not active", fp)
			}
			if len(l.active()) == 1 {
				return nil, fault.User(fault.Conflict, "err.detail.host.refusing_disable_last_active_key", map[string]string{"value": fmt.Sprint(user)}, "refusing to disable the last active key of %s", user)
			}
			d.Disable, status, event = []string{fp}, port.KeyDisabled, api.EventSSHKeyDisabled
		default: // revoke
			if l.isActive(fp) && len(l.active()) == 1 {
				return nil, fault.User(fault.Conflict, "err.detail.host.refusing_revoke_last_active_key", map[string]string{"value": fmt.Sprint(user)}, "refusing to revoke the last active key of %s", user)
			}
			status, event = port.KeyRevoked, api.EventSSHKeyRevoked
			if l.has(fp) {
				d.Remove = []string{fp}
			}
		}
		rec.Status, rec.UpdatedAt = status, m.Env.Now().Unix()
		ch := change{Put: []port.SSHKey{rec}, Event: event, Subject: user, Data: fp}
		var steps []api.Step
		if len(d.Enable)+len(d.Disable)+len(d.Remove) > 0 {
			steps = append(steps, apply(user, l, d))
		}
		st, err := m.commit(c.Call, ch, user, steps...)
		if err != nil {
			return nil, err
		}
		return api.OpResult{OpID: st.OpID, Text: api.Result("result.sshkey.status", "fingerprint", fp, "user", user, "status", status)}, nil
	}
}

func (m *Module) rotate(c module.TypedCall[api.SSHKeyRotateParams]) (any, error) {
	p := c.Params
	if err := m.target(c.Ctx, p.User); err != nil {
		return nil, err
	}
	old, err := m.managedKey(c.Ctx, p.User, p.OldFingerprint)
	if err != nil {
		return nil, err
	}
	k, err := authkeys.ParseSingle(p.PublicKey)
	if err != nil {
		return nil, err
	}
	l, err := m.live(c.Ctx, p.User)
	if err != nil {
		return nil, err
	}
	if l.has(k.Fingerprint) {
		return nil, fault.User(fault.Conflict, "err.detail.host.new_key_is_already_present", nil, "new key is already present")
	}
	d := api.SSHKeysDelta{Add: []string{k.Line()}}
	if l.has(old.Fingerprint) {
		d.Remove = []string{old.Fingerprint}
	}
	now := m.Env.Now().Unix()
	old.Status, old.UpdatedAt = port.KeyRevoked, now
	ch := change{Put: []port.SSHKey{old, {User: p.User, Fingerprint: k.Fingerprint, Name: old.Name, PublicKey: k.Line(), Status: port.KeyActive,
		AddedBy: port.KeyAddedByAirctl, CreatedAt: now, UpdatedAt: now}}, Event: api.EventSSHKeyRotated, Subject: p.User, Data: joined(old.Fingerprint, k.Fingerprint)}
	st, err := m.commit(c.Call, ch, p.User, apply(p.User, l, d))
	if err != nil {
		return nil, err
	}
	return api.OpResult{OpID: st.OpID, Text: api.Result("result.sshkey.replaced", "old", old.Fingerprint, "new", k.Fingerprint)}, nil
}

// generate has the host agent create a key pair whose private half stays in
// root's generated keys directory and installs the public half for the
// user.
func (m *Module) generate(c module.TypedCall[api.SSHKeyGenerateParams]) (any, error) {
	p := c.Params
	if err := m.target(c.Ctx, p.User); err != nil {
		return nil, err
	}
	label := p.Name
	if label == "" {
		label = "airctl"
	}
	if err := validate.Label(label, "name"); err != nil {
		return nil, err
	}
	l, err := m.live(c.Ctx, p.User)
	if err != nil {
		return nil, err
	}
	now := m.Env.Now()
	// unique even for two generations in one second: the UTC second for
	// the reader plus 32 random bits (the label is cut so the name stays
	// a valid label)
	tok := m.Env.IDs.Token()
	file := fmt.Sprintf("%.32s-%s-%s", label, now.UTC().Format("20060102T150405"), tok[len(tok)-8:])
	for _, g := range l.Generated {
		if path.Base(g.Path) == file {
			return nil, fault.User(fault.Conflict, "err.detail.node.exists", map[string]string{"kind": "key", "name": fmt.Sprint(g.Path)}, "a key %s already exists", g.Path)
		}
	}
	payload, _ := json.Marshal(api.SSHKeysGenerate{File: file, Comment: p.User + "@airctl-" + label})
	ch := change{Generated: &generated{User: p.User, File: file, Name: label, At: now.Unix()}, Event: api.EventSSHKeyGenerated, Subject: p.User}
	st, err := m.commit(c.Call, ch, p.User, api.Step{Intent: api.IntentSSHKeysGenerate, Target: p.User, Expect: l.Digest, Payload: payload})
	if err != nil {
		return nil, err
	}
	res := api.SSHKeyGenerateResult{OpID: st.OpID}
	if after, err := m.live(c.Ctx, p.User); err == nil {
		i := slices.IndexFunc(after.Generated, func(g api.GeneratedKey) bool { return path.Base(g.Path) == file })
		if i >= 0 {
			if k, err := authkeys.ParseSingle(after.Generated[i].PublicKey); err == nil {
				res.Fingerprint, res.PublicKey, res.PrivatePath = k.Fingerprint, k.Line(), after.Generated[i].Path
			}
		}
	}
	return res, nil
}

// cleanup has the host agent delete a user's generated private keys (their
// records stay: the public halves remain authorized until revoked).
func (m *Module) cleanup(c module.TypedCall[api.UserParams]) (any, error) {
	user := c.Params.User
	if err := m.target(c.Ctx, user); err != nil {
		return nil, err
	}
	l, err := m.live(c.Ctx, user)
	if err != nil {
		return nil, err
	}
	if len(l.Generated) == 0 {
		return api.OpResult{Text: api.Result("result.sshkey.none_staged", "user", user)}, nil
	}
	st, err := m.Planner.Change(c.Call, m, Kind, mustJSON(change{Subject: user}), user, 0, api.Step{Intent: api.IntentSSHKeysCleanup, Target: user})
	if err != nil {
		return nil, err
	}
	return api.OpResult{OpID: st.OpID, Text: api.Result("result.sshkey.staged_deleted", "user", user)}, nil
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
