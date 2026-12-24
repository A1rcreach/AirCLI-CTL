package dispatch

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/authz"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

func itemOpOf(def module.OpDef) api.Op {
	scope, ok := def.ItemScopeOf()
	if !ok || scope.Op == "" {
		return def.Op
	}
	return scope.Op
}

func (d *Dispatcher) collectionRequest(op api.Op, res module.Resource) bool {
	def, ok := d.Ops[op]
	if !ok {
		return false
	}
	scope, has := def.ItemScopeOf()
	return has && scope.OpensCollection() && res.ID == ""
}

func (d *Dispatcher) decideReq(op api.Op, meta api.OpMeta, res module.Resource, nodeID string) authz.DecideRequest {
	req := authz.DecideRequest{
		Op:         op,
		Meta:       meta,
		Resource:   res,
		NodeID:     nodeID,
		NodeLocal:  op.NodeLocal(),
		Collection: d.collectionRequest(op, res),
	}
	if req.Collection {
		if def, ok := d.Ops[op]; ok {
			if _, has := def.ItemScopeOf(); has {
				itemOp := itemOpOf(def)
				if itemOp != op {
					req.ItemOp = itemOp
					if itemDef, local := d.Ops[itemOp]; local {
						req.ItemMeta = itemDef.Meta
					} else {
						req.ItemMeta = meta
					}
				}
			}
		}
	}
	return req
}

func (d *Dispatcher) decide(ctx context.Context, caller module.Caller, op api.Op, meta api.OpMeta, res module.Resource, nodeID string) (authz.Snapshot, module.Decision) {
	snap := d.PDP.Snapshot(ctx, caller)
	dec := snap.Decide(d.decideReq(op, meta, res, nodeID))
	return snap, dec
}

// filterList drops list items the caller may not read using a single PDP
// snapshot. Scoped ops (reconcile.plan / reconcile.status) reuse Hub's
// precomputed Show map and re-evaluate on the already-loaded scopeRes if
// authorization changed during execution (zero extra describes). Other
// lists use preloaded Facts (O(1) DB txns) or one batched remote describe.
func (d *Dispatcher) filterList(ctx context.Context, caller module.Caller, nodeID string, def module.OpDef, meta api.OpMeta, params, res any, snap authz.Snapshot, scopeRes module.Resource, grant module.Grant) (any, error) {
	if def.ListFilter == nil {
		return res, nil
	}
	if hasScopedShow(def.Op) {
		return d.filterScopedList(ctx, caller, nodeID, def, meta, params, res, snap, scopeRes, grant.Hub)
	}
	if !snap.Valid() {
		snap = d.PDP.Snapshot(ctx, caller)
	}
	out, err := d.filterOnce(ctx, caller, nodeID, snap, def, res)
	if err != nil {
		return nil, err
	}
	n, err := d.PDP.Revision(ctx)
	if err != nil {
		return nil, err
	}
	if n == snap.Revision() && snap.Revision() == grant.Decision.Revision {
		return out, nil
	}
	// Authorization changed during listing: re-authorize and re-filter once.
	snap, dec := d.decide(ctx, caller, def.Op, meta, grant.Resource, nodeID)
	if !dec.Allow {
		return nil, fault.User(fault.Denied, "err.detail.dispatch.s_s", map[string]string{"op": fmt.Sprint(def.Op), "detail": fmt.Sprint(dec.Detail)}, "%s: %s", def.Op, dec.Detail)
	}
	out, err = d.filterOnce(ctx, caller, nodeID, snap, def, res)
	if err != nil {
		return nil, err
	}
	n, err = d.PDP.Revision(ctx)
	if err != nil {
		return nil, err
	}
	if n != snap.Revision() {
		return nil, fault.User(fault.Denied, "err.detail.dispatch.s_authorization_changed_while_listing", map[string]string{"value": fmt.Sprint(def.Op)}, "%s: authorization changed while listing", def.Op)
	}
	return out, nil
}

func (d *Dispatcher) filterScopedList(ctx context.Context, caller module.Caller, nodeID string, def module.OpDef, meta api.OpMeta, params, res any, snap authz.Snapshot, scopeRes module.Resource, hub module.HubDecision) (any, error) {
	nextSnap, _, changed, err := d.PDP.StillValid(ctx, snap, d.decideReq(def.Op, meta, scopeRes, nodeID))
	if err != nil {
		return nil, err
	}
	if changed {
		hub, err = d.followUp(nextSnap, def.Op, params, scopeRes, nodeID)
		if err != nil {
			return nil, err
		}
		n, err := d.PDP.Revision(ctx)
		if err != nil {
			return nil, err
		}
		if n != nextSnap.Revision() {
			return nil, fault.User(fault.Denied, "err.detail.dispatch.s_authorization_changed_while_listing", map[string]string{"value": fmt.Sprint(def.Op)}, "%s: authorization changed while listing", def.Op)
		}
	}
	out := def.ListFilter.Keep(res, hub.AllowsShow)
	if def.Op == api.OpReconcilePlan && !hub.Apply {
		if pr, ok := out.(api.PlanResult); ok {
			pr.ID = ""
			pr.ExpiresAt = 0
			out = pr
		}
	}
	return out, nil
}

func (d *Dispatcher) filterOnce(ctx context.Context, caller module.Caller, nodeID string, snap authz.Snapshot, def module.OpDef, res any) (any, error) {
	op := itemOpOf(def)
	itemMeta := def.Meta
	if itemDef, local := d.Ops[op]; local {
		itemMeta = itemDef.Meta
	}
	keep := map[string]bool{}

	// Fast path 1: batch-load authoritative resource facts (O(1) DB txns, fail-closed on error).
	if def.ListFilter.LoadFacts != nil && !d.isRemoteNode(op, nodeID) {
		facts, err := def.ListFilter.LoadFacts(ctx, res)
		if err != nil {
			return nil, err
		}
		for _, it := range facts {
			dec := snap.Decide(authz.DecideRequest{Op: op, Meta: itemMeta, Resource: it.Resource, NodeID: nodeID, NodeLocal: op.NodeLocal()})
			if dec.Allow {
				keep[it.Name] = true
			}
		}
		return def.ListFilter.Keep(res, func(name string) bool { return keep[name] }), nil
	}

	names := def.ListFilter.Names(res)
	if len(names) == 0 {
		return def.ListFilter.Keep(res, func(string) bool { return false }), nil
	}

	// Fast path 2: remote node list uses ONE batched OpNodeDescribe RPC instead of N RTTs.
	if d.isRemoteNode(op, nodeID) {
		spec, ok := api.Ops[op]
		if ok && spec.Resource.Field != "" {
			asks := make([]api.NodeDescribeAsk, 0, len(names))
			for _, name := range names {
				params, err := spec.Params(op, name)
				if err != nil {
					return nil, err
				}
				raw, _ := json.Marshal(params)
				asks = append(asks, api.NodeDescribeAsk{Op: op, Params: raw})
			}
			described, err := d.RemoteDescribeMany(ctx, nodeID, asks)
			if err != nil {
				return nil, err
			}
			for i, name := range names {
				if i >= len(described) {
					continue
				}
				m, r, err := d.factsOfDescribed(op, described[i])
				if err != nil {
					return nil, err
				}
				dec := snap.Decide(authz.DecideRequest{Op: op, Meta: m, Resource: r, NodeID: nodeID, NodeLocal: op.NodeLocal()})
				if dec.Allow {
					keep[name] = true
				}
			}
			return def.ListFilter.Keep(res, func(name string) bool { return keep[name] }), nil
		}
	}

	// Fallback: resolve item resources locally (simple named/owned kinds require no DB txn).
	for _, name := range names {
		r, err := d.ItemResource(ctx, caller, nodeID, def, op, name)
		if err != nil {
			return nil, err
		}
		dec := snap.Decide(authz.DecideRequest{Op: op, Meta: itemMeta, Resource: r, NodeID: nodeID, NodeLocal: op.NodeLocal()})
		if dec.Allow {
			keep[name] = true
		}
	}
	return def.ListFilter.Keep(res, func(name string) bool { return keep[name] }), nil
}

// allowStreamItem authorizes one emitted frame of a streaming op against the
// active PDP snapshot using the op's declared StreamFilter.
func (d *Dispatcher) allowStreamItem(ctx context.Context, caller module.Caller, nodeID string, snap authz.Snapshot, def module.OpDef, item any) (bool, error) {
	if def.StreamFilter == nil || def.StreamFilter.ItemName == nil {
		return true, nil
	}
	name := def.StreamFilter.ItemName(item)
	op := itemOpOf(def)
	itemMeta, err := d.MetaOf(op)
	if err != nil {
		return false, err
	}
	r, err := d.ItemResource(ctx, caller, nodeID, def, op, name)
	if err != nil {
		return false, err
	}
	dec := snap.Decide(authz.DecideRequest{Op: op, Meta: itemMeta, Resource: r, NodeID: nodeID, NodeLocal: op.NodeLocal()})
	return dec.Allow, nil
}

// ItemResource builds the module.Resource for one named item of a list.
func (d *Dispatcher) ItemResource(ctx context.Context, caller module.Caller, nodeID string, def module.OpDef, op api.Op, name string) (module.Resource, error) {
	spec, ok := api.Ops[op]
	if ok && spec.Resource.Field != "" && !d.isRemoteNode(op, nodeID) {
		params, err := spec.Params(op, name)
		if err != nil {
			return module.Resource{}, err
		}
		raw, _ := json.Marshal(params)
		_, res, err := d.Facts(ctx, caller, nodeID, op, params, raw)
		return res, err
	}
	scope, _ := def.ItemScopeOf()
	kind := scope.Kind
	if kind == "" && ok {
		kind = string(spec.Resource.Of())
	}
	if scope.Owner {
		return module.OwnedResource(kind, name, name), nil
	}
	return module.NamedResource(kind, name), nil
}
