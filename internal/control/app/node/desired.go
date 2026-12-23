package node

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/platsign"
)

func (m *Module) desiredSubmit(c module.TypedCall[api.NodeDesiredSubmitParams]) (any, error) {
	p := c.Params
	if strings.TrimSpace(p.IntentsJSON) == "" {
		return nil, fault.User(fault.Invalid, "err.detail.node.intents_json_required", nil, "intents_json required")
	}
	if !json.Valid([]byte(p.IntentsJSON)) {
		return nil, fault.User(fault.Invalid, "err.detail.node.intents_json_must_be_json", nil, "intents_json must be JSON")
	}
	ttl := p.TTLSec
	if ttl <= 0 {
		ttl = defaultDesiredTTL
	}
	now := m.now()
	var env api.NodeDesiredEnvelope
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		if _, err := m.requireHub(r); err != nil {
			return err
		}
		n, ok, err := r.NodeGet(p.NodeID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "node", "name": fmt.Sprint(p.NodeID)}, "node %s not found", p.NodeID)
		}
		if n.Status == dn.StatusRevoked {
			return fault.User(fault.Denied, "err.detail.node.revoked", nil, "node revoked")
		}
		gen := n.PendingGen + 1
		if gen <= n.AppliedGen {
			gen = n.AppliedGen + 1
		}
		priv, _, okKey, err := m.platformKeyGet(r)
		if err != nil {
			return err
		}
		if !okKey {
			return fault.User(fault.Internal, "err.detail.node.hub_signing_key_missing", nil, "hub signing key missing")
		}
		de := dn.DesiredEnvelope{NodeID: p.NodeID, Generation: gen, IssuedAt: now, ExpiresAt: now + int64(ttl), IntentsJSON: p.IntentsJSON}
		sig, err := platsign.Sign(ed25519.PrivateKey(priv), dn.CanonicalUnsigned(de))
		if err != nil {
			return err
		}
		de.Signature = sig
		if err := r.DesiredPut(de); err != nil {
			return err
		}
		n.PendingGen = gen
		if err := r.NodePut(n); err != nil {
			return err
		}
		env = api.NodeDesiredEnvelope{NodeID: de.NodeID, Generation: de.Generation, IssuedAt: de.IssuedAt, ExpiresAt: de.ExpiresAt, IntentsJSON: de.IntentsJSON, Signature: de.Signature}
		return nil
	})
	return api.NodeDesiredSubmitResult{Envelope: env}, err
}

func (m *Module) desiredGet(c module.TypedCall[api.NodeDesiredGetParams]) (any, error) {
	p := c.Params
	now := m.now()
	var present bool
	var env api.NodeDesiredEnvelope
	err := m.Store.Read(c.Ctx, func(r Repo) error {
		n, ok, err := r.NodeGet(p.NodeID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "node", "name": fmt.Sprint(p.NodeID)}, "node %s not found", p.NodeID)
		}
		e, ok, err := r.DesiredGet(p.NodeID)
		if err != nil {
			return err
		}
		if !ok || e.Generation <= n.AppliedGen {
			return nil
		}
		if err := dn.EnvelopeFresh(e, now); err != nil {
			return nil
		}
		present = true
		env = api.NodeDesiredEnvelope{NodeID: e.NodeID, Generation: e.Generation, IssuedAt: e.IssuedAt, ExpiresAt: e.ExpiresAt, IntentsJSON: e.IntentsJSON, Signature: e.Signature}
		return nil
	})
	return api.NodeDesiredGetResult{Present: present, Envelope: env}, err
}

func (m *Module) desiredAck(c module.TypedCall[api.NodeDesiredAckParams]) (any, error) {
	p := c.Params
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		n, ok, err := r.NodeGet(p.NodeID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "node", "name": fmt.Sprint(p.NodeID)}, "node %s not found", p.NodeID)
		}
		if err := dn.NextGeneration(n.AppliedGen, p.Generation); err != nil && !(p.Generation == n.AppliedGen && !p.OK) {
			// allow ack of current pending even if equal only on failure retry? require strict increase on success
			if p.OK {
				return err
			}
		}
		if p.OK {
			if err := dn.NextGeneration(n.AppliedGen, p.Generation); err != nil {
				return err
			}
			n.AppliedGen = p.Generation
			if n.PendingGen == p.Generation {
				_ = r.DesiredDelete(p.NodeID)
			}
		}
		return r.NodePut(n)
	})
	if err != nil {
		return nil, err
	}
	return api.OpResult{}, nil
}
