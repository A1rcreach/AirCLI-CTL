package e2e_test

import (
	"context"
	"errors"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/authz"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/air-kit/go/authz/schema"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

func strPtr(s string) *string { return &s }

func expectAPIError(t *testing.T, err error, wantCode api.Code, wantDetailKey string) {
	t.Helper()
	if err == nil {
		t.Fatalf("got nil error, want %s (%s)", wantCode, wantDetailKey)
	}
	var ae *api.Error
	if !errors.As(err, &ae) {
		t.Fatalf("got non-API error %T: %v", err, err)
	}
	if ae.Code != wantCode {
		t.Fatalf("code = %s, want %s (text=%+v, err=%s)", ae.Code, wantCode, ae.Text, ae.Error())
	}
	if wantDetailKey != "" && ae.Text.Key != wantDetailKey {
		t.Fatalf("text.key = %q, want %q (text=%+v)", ae.Text.Key, wantDetailKey, ae.Text)
	}
}

func authzRev(t *testing.T, w *world.World) int64 {
	t.Helper()
	rev, err := w.CTL.Dispatcher.PDP.Revision(context.Background())
	if err != nil {
		t.Fatalf("read authz_revision: %v", err)
	}
	return rev
}

// TestIdentityGroupAndAttrLifecycle verifies:
//  1. All 5 identity group/attr write ops return non-empty structured OpResult.Text.
//  2. group.list returns members across groups via batch load.
//  3. Missing group on member.add returns AIR-NOT-FOUND with err.detail.identity.missing (never AIR-INTERNAL);
//     missing account/membership returns structured NotFound.
//  4. Deleting a group with active members bumps authz_revision (ON DELETE CASCADE parent trigger)
//     and revokes subject.groups-based access immediately (including active stream StillValid).
//  5. account.attr.set rejects reserved/invalid keys and enables eq(subject.<key>, ...) rules.
func TestIdentityGroupAndAttrLifecycle(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Accounts.AddUser("worker")
	w.Account("worker", "", "worker")

	// 1. group.create returns structured receipt; bad note rejected.
	var res api.OpResult
	w.Must("alice", api.OpIdentityGroupCreate, api.IdentityGroupCreateParams{Name: "ops", Note: "operations team"}, &res)
	if res.Text.Key != "result.identity.group_created" {
		t.Fatalf("group.create receipt = %+v", res.Text)
	}
	expectAPIError(t, w.As("alice", api.OpIdentityGroupCreate, api.IdentityGroupCreateParams{Name: "badnote", Note: "a\nb"}, nil), api.CodeInvalid, "")

	// 2. group.member.add returns structured receipt.
	res = api.OpResult{}
	w.Must("alice", api.OpIdentityGroupMemberAdd, api.IdentityGroupMemberParams{Group: "ops", Account: "worker"}, &res)
	if res.Text.Key != "result.identity.group_member_added" {
		t.Fatalf("group.member.add receipt = %+v", res.Text)
	}

	// Empty second group to verify batch group.list returns non-nil empty member slices.
	w.Must("alice", api.OpIdentityGroupCreate, api.IdentityGroupCreateParams{Name: "emptygrp"}, nil)
	var groups []api.IdentityGroupInfo
	w.Must("alice", api.OpIdentityGroupList, api.Empty{}, &groups)
	byName := map[string][]string{}
	for _, g := range groups {
		byName[g.Name] = g.Members
	}
	if len(byName["ops"]) != 1 || byName["ops"][0] != "worker" {
		t.Fatalf("group.list ops = %v", byName["ops"])
	}
	if byName["emptygrp"] == nil || len(byName["emptygrp"]) != 0 {
		t.Fatalf("group.list emptygrp = %#v, want non-nil empty slice", byName["emptygrp"])
	}

	// 3. Invalid group and account names are rejected with AIR-INVALID before hitting storage.
	expectAPIError(t, w.As("alice", api.OpIdentityGroupDelete, api.NameParams{Name: "BAD!"}, nil), api.CodeInvalid, "")
	expectAPIError(t, w.As("alice", api.OpIdentityGroupMemberAdd, api.IdentityGroupMemberParams{Group: "BAD!", Account: "worker"}, nil), api.CodeInvalid, "")
	expectAPIError(t, w.As("alice", api.OpIdentityGroupMemberAdd, api.IdentityGroupMemberParams{Group: "ops", Account: "BAD!"}, nil), api.CodeInvalid, "")
	expectAPIError(t, w.As("alice", api.OpIdentityGroupMemberRemove, api.IdentityGroupMemberParams{Group: "BAD!", Account: "worker"}, nil), api.CodeInvalid, "")
	expectAPIError(t, w.As("alice", api.OpIdentityGroupMemberRemove, api.IdentityGroupMemberParams{Group: "ops", Account: "BAD!"}, nil), api.CodeInvalid, "")
	expectAPIError(t, w.As("alice", api.OpIdentityAccountAttrSet, api.AccountAttrSetParams{Name: "BAD!", Key: "team", Value: "sre"}, nil), api.CodeInvalid, "")
	expectAPIError(t, w.As("alice", api.OpIdentityAccountAttrList, api.AccountAttrListParams{Name: "BAD!"}, nil), api.CodeInvalid, "")

	// 4. Structured NotFound errors (symmetric missing-group semantics on add and remove; no AIR-INTERNAL on missing group FK).
	expectAPIError(t, w.As("alice", api.OpIdentityGroupMemberAdd, api.IdentityGroupMemberParams{Group: "nosuchgrp", Account: "worker"}, nil), api.CodeNotFound, "err.detail.identity.missing")
	expectAPIError(t, w.As("alice", api.OpIdentityGroupMemberRemove, api.IdentityGroupMemberParams{Group: "nosuchgrp", Account: "worker"}, nil), api.CodeNotFound, "err.detail.identity.missing")
	expectAPIError(t, w.As("alice", api.OpIdentityGroupMemberAdd, api.IdentityGroupMemberParams{Group: "ops", Account: "nosuchacc"}, nil), api.CodeNotFound, "err.detail.identity.missing")
	expectAPIError(t, w.As("alice", api.OpIdentityGroupMemberRemove, api.IdentityGroupMemberParams{Group: "emptygrp", Account: "worker"}, nil), api.CodeNotFound, "err.detail.identity.group_member_not_found")
	expectAPIError(t, w.As("alice", api.OpIdentityGroupDelete, api.NameParams{Name: "nosuchgrp"}, nil), api.CodeNotFound, "err.detail.identity.missing")

	// 4. Grant permission conditioned on contains(subject.groups, "ops").
	w.Must("alice", api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account: "worker",
		Source:  port.GrantDirect,
		Rules: []api.RoleRule{{
			Effect: string(spi.EffectAllow),
			Ops:    []string{string(api.OpServiceList)},
			When: []api.Cond{{
				Contains: &api.Cmp{
					Left:  api.Expr{Ref: "subject.groups"},
					Right: api.Expr{Str: strPtr("ops")},
				},
			}}, Fields: api.AllFields(),
		}},
	}, nil)

	var listRes api.ServiceListResult
	w.Must("worker", api.OpServiceList, api.Empty{}, &listRes)

	revBefore := authzRev(t, w)
	caller := module.Caller{User: "worker", Via: "cli"}
	req := authz.DecideRequest{
		Op:         api.OpServiceList,
		Meta:       schema.ActionMeta{Mode: schema.ModeAuthorized},
		Resource:   module.KindResource(module.Service),
		Collection: true,
	}
	snap := w.CTL.Dispatcher.PDP.Snapshot(context.Background(), caller)
	if dec := snap.Decide(req); !dec.Allow {
		t.Fatal("expected worker in ops to be allowed service.list before group delete")
	}

	// P0: deleting a group with active members MUST bump authz_revision and revoke active streams.
	res = api.OpResult{}
	w.Must("alice", api.OpIdentityGroupDelete, api.NameParams{Name: "ops"}, &res)
	if res.Text.Key != "result.identity.group_deleted" {
		t.Fatalf("group.delete receipt = %+v", res.Text)
	}
	revAfter := authzRev(t, w)
	if revAfter <= revBefore {
		t.Fatalf("authz_revision did not advance after deleting group with members: before=%d after=%d", revBefore, revAfter)
	}
	expectAPIError(t, w.As("worker", api.OpServiceList, api.Empty{}, nil), api.CodeDenied, "")
	afterSnap, dec, rechecked, err := w.CTL.Dispatcher.PDP.StillValid(context.Background(), snap, req)
	expectAPIError(t, err, api.CodeDenied, "err.detail.access.permission_withdrawn")
	if !rechecked || dec.Allow {
		t.Fatalf("StillValid did not recheck and deny after group delete: rechecked=%v dec=%+v", rechecked, dec)
	}
	if afterSnap.Revision() <= snap.Revision() {
		t.Fatalf("snapshot revision did not advance: before=%d after=%d", snap.Revision(), afterSnap.Revision())
	}

	// 5. group.member.remove receipt.
	w.Must("alice", api.OpIdentityGroupMemberAdd, api.IdentityGroupMemberParams{Group: "emptygrp", Account: "worker"}, nil)
	res = api.OpResult{}
	w.Must("alice", api.OpIdentityGroupMemberRemove, api.IdentityGroupMemberParams{Group: "emptygrp", Account: "worker"}, &res)
	if res.Text.Key != "result.identity.group_member_removed" {
		t.Fatalf("group.member.remove receipt = %+v", res.Text)
	}

	// 6. account.attr.set validation, receipt, and policy rule evaluation.
	for _, badKey := range []string{"", "user", "host", "groups", "BadKey", "a b"} {
		expectAPIError(t, w.As("alice", api.OpIdentityAccountAttrSet, api.AccountAttrSetParams{Name: "worker", Key: badKey, Value: "x"}, nil), api.CodeInvalid, "")
	}
	expectAPIError(t, w.As("alice", api.OpIdentityAccountAttrSet, api.AccountAttrSetParams{Name: "nosuchacc", Key: "team", Value: "sre"}, nil), api.CodeNotFound, "err.detail.identity.missing")

	revBefore = authzRev(t, w)
	res = api.OpResult{}
	w.Must("alice", api.OpIdentityAccountAttrSet, api.AccountAttrSetParams{Name: "worker", Key: "team", Value: "sre"}, &res)
	if res.Text.Key != "result.identity.account_attr_set" {
		t.Fatalf("account.attr.set receipt = %+v", res.Text)
	}
	if authzRev(t, w) <= revBefore {
		t.Fatal("authz_revision did not advance after account.attr.set")
	}

	w.Must("alice", api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account: "worker",
		Source:  port.GrantDirect,
		Rules: []api.RoleRule{{
			Effect: string(spi.EffectAllow),
			Ops:    []string{string(api.OpRuntimeList)},
			When: []api.Cond{{
				Eq: &api.Cmp{
					Left:  api.Expr{Ref: "subject.team"},
					Right: api.Expr{Str: strPtr("sre")},
				},
			}}, Fields: api.AllFields(),
		}},
	}, nil)
	var rt api.RuntimeListResult
	w.Must("worker", api.OpRuntimeList, api.Empty{}, &rt)
}
