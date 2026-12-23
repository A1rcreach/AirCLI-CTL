package dispatch

import (
	"context"
	"encoding/json"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/authz"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/air-kit/go/authz/schema"
)

// streamGuard enforces continuous authorization across streaming responses and
// interactive sessions. On each frame it takes the PDP.StillValid O(1)
// revision/expiry fast path; only when authz_revision advances or a temporary
// grant transition fires does it reload facts (locally or over StreamDescribe)
// and re-decide, refreshing the active snapshot, grant, field scope and
// tracked revision.
type streamGuard struct {
	d      *Dispatcher
	ctx    context.Context
	caller module.Caller
	nodeID string
	op     api.Op
	meta   schema.ActionMeta
	params any
	raw    json.RawMessage
	snap   authz.Snapshot
	grant  module.Grant
}

func (d *Dispatcher) newStreamGuard(ctx context.Context, caller module.Caller, req api.Request, meta schema.ActionMeta, snap authz.Snapshot, params any, grant module.Grant) *streamGuard {
	return &streamGuard{
		d:      d,
		ctx:    ctx,
		caller: caller,
		nodeID: req.NodeID,
		op:     req.Op,
		meta:   meta,
		params: params,
		raw:    req.Params,
		snap:   snap,
		grant:  grant,
	}
}

// Recheck verifies that the stream's authorization is still valid.
func (g *streamGuard) Recheck() error {
	nextSnap, _, changed, err := g.d.PDP.StillValid(g.ctx, g.snap, g.d.decideReq(g.op, g.meta, g.grant.Resource, g.nodeID))
	if !changed {
		return err
	}
	if err != nil && module.Code(err) != api.CodeDenied {
		return err
	}
	// Authorization revision or grant window changed: reload target facts once
	// and re-evaluate against the freshly rebuilt nextSnap (no second Snapshot).
	meta, res, execNode, lerr := g.d.loadFacts(g.ctx, g.caller, g.nodeID, string(g.op), g.params, g.raw)
	if lerr != nil {
		return lerr
	}
	g.snap = nextSnap
	g.meta = meta
	dec := nextSnap.Decide(g.d.decideReq(g.op, meta, res, execNode))
	if !dec.Allow {
		return denied(g.op, g.caller.User, dec)
	}
	hub, herr := g.d.followUp(nextSnap, g.op, g.params, res, execNode)
	if herr != nil {
		return herr
	}
	g.grant.Decision = dec
	g.grant.Resource = res
	g.grant.Hub = hub
	return nil
}

// Revision returns the latest verified authorization revision.
func (g *streamGuard) Revision() int64 { return g.grant.Decision.Revision }

// Fields returns the latest verified field scope.
func (g *streamGuard) Fields() schema.FieldSet { return g.grant.Decision.Fields }

// GateRaw rechecks authorization and crops a streaming wire response in place.
func (g *streamGuard) GateRaw(r api.Response) (api.Response, error) {
	if err := g.Recheck(); err != nil {
		return api.Response{}, err
	}
	cropped, err := cropRaw(r.Result, g.grant.Decision.Fields)
	if err != nil {
		return api.Response{}, err
	}
	r.AuthzRevision = g.grant.Decision.Revision
	r.Result = cropped
	return r, nil
}
