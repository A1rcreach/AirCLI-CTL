package policy

import (
	"slices"
	"strings"
	"testing"
)

var testMetas = map[string]OpMeta{
	"host_user.create": {Mode: ModeAuthorized},
	"identity.whoami":  {Mode: ModeSelf},
	"identity.login":   {Mode: ModeAnonymous},
	"host_user.show":   {Mode: ModeAuthorized, ExplicitOnly: true},
	"sshkey.add":       {Mode: ModeAuthorized, OwnerRelation: true},
	"sshkey.list":      {Mode: ModeAuthorized, OwnerRelation: true},
	"service.stop":     {Mode: ModeAuthorized},
	"service.start":    {Mode: ModeAuthorized},
	"service.delete":   {Mode: ModeAuthorized},
	"plan.apply":       {Mode: ModeInternal},
	"access.role.edit": {Mode: ModeAuthorized},
	"identity.passwd":  {Mode: ModeAuthorized, OwnerRelation: true},
}

func TestCheckRules(t *testing.T) {
	for op, want := range map[string]string{
		"service.stop":     "",
		"service.*":        "",
		"host_user.show":   "",
		"host_user.create": "",
		"user.*":           "selects no delegable operation",
		"plan.apply":       "only authorized operations",
		"no.such":          "unknown operation",
		"*":                "a wildcard is a prefix",
		"service.":         "unknown operation",
		"identity.whoami":  "never part of a grant",
		"identity.login":   "only authorized operations",
	} {
		err := CheckRules(testMetas, []Rule{{Effect: EffectAllow, Ops: []string{op}}}, nil)
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("CheckRules(%q) = %v, want %q", op, err, want)
		}
	}
	if err := CheckRules(testMetas, []Rule{{Effect: EffectAllow, Ops: []string{"service.stop"}, When: []Cond{EqStr("resource.plain", "true")}}}, nil); err != nil {
		t.Errorf("valid when condition rejected: %v", err)
	}
	if err := CheckRules(testMetas, []Rule{{}}, nil); err == nil {
		t.Error("a rule without operations was accepted")
	}
}

func TestFieldSetUnionDisjointNeverEscalatesToAll(t *testing.T) {
	res := NamedResource(HostUser, "alice")
	bob := Subject{User: "bob", Roles: []string{"r1", "r2"}}
	grants := []Grant{
		{ID: "g1", Account: "bob", Source: GrantRole, Role: "r1", Version: "role/r1@1", Rules: []Rule{
			{Effect: EffectAllow, Ops: []string{"host_user.show"}, Fields: []string{"name"}},
		}},
		{ID: "g2", Account: "bob", Source: GrantRole, Role: "r2", Version: "role/r2@1", Rules: []Rule{
			{Effect: EffectAllow, Ops: []string{"host_user.show"}, Fields: []string{"keys"}},
		}},
	}
	d, _ := Evaluate(Request{Subject: bob, Op: "host_user.show", Meta: testMetas["host_user.show"], Resource: res}, grants)
	if !d.Allow {
		t.Fatalf("expected allow, got %+v", d)
	}
	if d.Fields.All {
		t.Fatalf("SECURITY: disjoint narrow FieldSets escalated to AllFields: %+v", d.Fields)
	}
	if !slices.Equal(d.Fields.List, []string{"keys", "name"}) {
		t.Fatalf("expected union [keys name], got %+v", d.Fields.List)
	}
	if d.Fields.Allows("uid") {
		t.Fatalf("disjoint union must not allow ungranted field 'uid'")
	}
}

func TestCondKleeneK3Commutativity(t *testing.T) {
	r := Request{Subject: Subject{User: "bob"}}
	attrs := map[string]string{} // resource.env is missing -> TriUnknown
	unknown := EqStr("resource.env", "prod")
	knownFalse := EqStr("subject.user", "alice")

	c1 := NotCond(AllCond(unknown, knownFalse))
	c2 := NotCond(AllCond(knownFalse, unknown))

	s1 := c1.Eval(r, attrs)
	s2 := c2.Eval(r, attrs)
	if s1 != TriTrue || s2 != TriTrue {
		t.Fatalf("Kleene K3 commutativity broken: c1=%v c2=%v, want both TriTrue", s1, s2)
	}
}

func TestCondTypeSystemAndSpaces(t *testing.T) {
	// subject.groups must NOT be allowed in ordered/scalar comparisons.
	bad := []Cond{
		{Lt: &Cmp{Left: RefExpr("subject.groups"), Right: StrExpr("a")}},
		{Prefix: &Cmp{Left: RefExpr("subject.groups"), Right: StrExpr("ops")}},
		{Eq: &Cmp{Left: RefExpr("subject.groups"), Right: StrExpr("ops")}},
		{In: &InCmp{Left: RefExpr("subject.groups"), Right: []string{"ops"}}},
		{Lt: &Cmp{Left: RefExpr("context.now"), Right: StrExpr("100")}},
	}
	for _, c := range bad {
		if err := CheckCond(c); err == nil {
			t.Errorf("expected type error for %+v", c)
		}
	}
	// Literal with spaces must be accepted and match accurately.
	withSpace := EqStr("resource.note", "prod cluster")
	if err := CheckCond(withSpace); err != nil {
		t.Fatalf("literal with spaces rejected: %v", err)
	}
	if !withSpace.Holds(Request{}, map[string]string{"note": "prod cluster"}) {
		t.Fatalf("literal with spaces did not match")
	}
	// Set operator works cleanly.
	hasGroup := ContainsStr("subject.groups", "platform ops")
	if err := CheckCond(hasGroup); err != nil {
		t.Fatalf("contains failed check: %v", err)
	}
	if !hasGroup.Holds(Request{Subject: Subject{Groups: []string{"platform ops"}}}, nil) {
		t.Fatalf("contains failed to match group with space")
	}
}

func TestCoversTimeWindowMonotonicity(t *testing.T) {
	bob := Subject{User: "bob"}
	temp := []Grant{{
		ID: "g-temp", Account: "bob", Source: GrantTemporary,
		NotBefore: 100, NotAfter: 200,
		Rules: []Rule{{Effect: EffectAllow, Ops: []string{"service.start"}}},
	}}
	want := []Rule{{Effect: EffectAllow, Ops: []string{"service.start"}}}

	if err := Covers(bob, temp, testMetas, want, Window{0, 0}, "web"); err == nil {
		t.Fatal("SECURITY: temporary grant was allowed to delegate a permanent grant")
	}
	if err := Covers(bob, temp, testMetas, want, Window{100, 201}, "web"); err == nil {
		t.Fatal("SECURITY: temporary grant was allowed to delegate a longer window")
	}
	if err := Covers(bob, temp, testMetas, want, Window{110, 190}, "web"); err != nil {
		t.Fatalf("valid narrower window refused: %v", err)
	}
}

func TestCoversDisjointDenyAllowed(t *testing.T) {
	bob := Subject{User: "bob"}
	held := []Grant{{
		ID: "g1", Account: "bob", Source: GrantDirect,
		Rules: []Rule{
			{Effect: EffectAllow, Ops: []string{"service.start"}},
			{Effect: EffectDeny, Ops: []string{"service.start"}, When: []Cond{EqStr("resource.home", "prod")}},
		},
	}}
	wantDev := []Rule{{Effect: EffectAllow, Ops: []string{"service.start"}, When: []Cond{EqStr("resource.home", "dev")}}}
	if err := Covers(bob, held, testMetas, wantDev, Window{}, "web"); err != nil {
		t.Fatalf("disjoint conditional deny falsely blocked dev grant: %v", err)
	}
	wantProd := []Rule{{Effect: EffectAllow, Ops: []string{"service.start"}, When: []Cond{EqStr("resource.home", "prod")}}}
	if err := Covers(bob, held, testMetas, wantProd, Window{}, "web"); err == nil {
		t.Fatal("overlapping conditional deny failed to block prod grant")
	}
	wantAll := []Rule{{Effect: EffectAllow, Ops: []string{"service.start"}}}
	if err := Covers(bob, held, testMetas, wantAll, Window{}, "web"); err == nil {
		t.Fatal("unconditional grant bypassed conditional deny")
	}
}

func TestCoversNoCartesianExplosion(t *testing.T) {
	bob := Subject{User: "bob"}
	var conds []Cond
	for i := 0; i < 10; i++ {
		key := "resource.k" + string(rune('a'+i))
		conds = append(conds, InStr(key, "alpha", "beta", "gamma", "delta", "epsilon"))
	}
	held := []Grant{{
		ID: "g1", Account: "bob", Source: GrantDirect,
		Rules: []Rule{{Effect: EffectAllow, Ops: []string{"service.start"}, When: conds}},
	}}
	want := []Rule{{Effect: EffectAllow, Ops: []string{"service.start"}, When: conds}}
	if err := Covers(bob, held, testMetas, want, Window{}, "web"); err != nil {
		t.Fatalf("identical multi-axis rule failed Covers: %v", err)
	}
}

func TestEvaluateMatrix(t *testing.T) {
	plain := WithAttrs(Service, "web", map[string]string{"kind": Service, "name": "web", "home": "server", "plain": "true"})
	priv := WithAttrs(Service, "db", map[string]string{"kind": Service, "name": "db", "home": "server", "plain": "false"})
	perms := []Version{
		{Role: "deployer", Version: 7, Rules: []Rule{{Effect: EffectAllow, Ops: []string{"service.start", "service.stop"}, When: []Cond{EqStr("resource.plain", "true")}}}},
		{Role: RoleMember, Version: 2, Rules: MemberTemplate()},
	}
	admin := Subject{User: "admin", Roles: []string{RoleAdmin}, Host: "root"}
	root := Subject{User: "root", Root: true}
	ops := Subject{User: "ops", Roles: []string{"deployer"}}
	bob := Subject{User: "bob", Roles: []string{RoleMember}, Host: "bob-host"}
	anon := Subject{}
	adminGrant := Grant{Source: GrantRole, Role: RoleAdmin, Rules: AdminTemplate(testMetas), Version: "role/admin"}

	cases := []struct {
		s     Subject
		op    string
		res   Resource
		allow bool
		rule  string
	}{
		{root, "host_user.create", NoResource(), true, "builtin/root"},
		{admin, "host_user.create", NoResource(), true, "role/admin"},
		{bob, "host_user.create", NoResource(), false, "builtin/deny"},
		{bob, "identity.whoami", NoResource(), true, "builtin/self"},
		{anon, "identity.whoami", NoResource(), false, "builtin/deny"},
		{anon, "identity.login", NoResource(), true, "builtin/anonymous"},
		{bob, "host_user.show", HostOwnedResource(HostUser, "alice", "alice"), true, "role/member@2"},
		{ops, "host_user.show", HostOwnedResource(HostUser, "alice", "alice"), false, "builtin/deny"},
		{bob, "sshkey.add", HostOwnedResource(SSHKey, "bob-host", "bob-host"), true, "builtin/owner"},
		{bob, "sshkey.add", HostOwnedResource(SSHKey, "bob", "bob"), false, "builtin/deny"},
		{bob, "identity.passwd", OwnedResource(Account, "bob", "bob"), true, "builtin/owner"},
		{ops, "service.stop", plain, true, "role/deployer@7"},
		{ops, "service.stop", priv, false, "builtin/deny"},
		{ops, "service.delete", plain, false, "builtin/deny"},
		{admin, "plan.apply", plain, false, "builtin/deny"},
		{admin, "no.such", NoResource(), false, "builtin/deny"},
	}
	for _, c := range cases {
		held := RoleGrants(perms)
		if c.s.Admin() {
			held = append(held, adminGrant)
		}
		d, _ := Evaluate(Request{Subject: c.s, Op: c.op, Meta: testMetas[c.op], Resource: c.res}, held)
		if d.Allow != c.allow || d.Rule != c.rule {
			t.Errorf("%s %s: got %+v, want allow=%v rule=%s", c.s.User, c.op, d, c.allow, c.rule)
		}
	}
}

func TestContextNodeRejectsNonExactOpsWriteAndEval(t *testing.T) {
	// 1. Write-time CheckCond rejects prefix/lt/gt/le/ge on context.node.
	bad := []Cond{
		PrefixStr("context.node", "local"),
		{Lt: &Cmp{Left: RefExpr("context.node"), Right: StrExpr("local")}},
		{Gt: &Cmp{Left: RefExpr("context.node"), Right: StrExpr("local")}},
		{Le: &Cmp{Left: RefExpr("context.node"), Right: StrExpr("local")}},
		{Ge: &Cmp{Left: RefExpr("context.node"), Right: StrExpr("local")}},
	}
	for _, c := range bad {
		if err := CheckCond(c); err == nil {
			t.Errorf("CheckCond unexpectedly accepted %+v on context.node", c)
		}
	}
	// Exact identity ops remain allowed.
	for _, c := range []Cond{EqStr("context.node", "local"), NeStr("context.node", "local"), InStr("context.node", "local"), ExistsRef("context.node")} {
		if err := CheckCond(c); err != nil {
			t.Errorf("CheckCond unexpectedly rejected exact op %+v: %v", c, err)
		}
	}

	// 2. Legacy stored allow rule with context.node+prefix fails closed in
	//    both single-resource and collection mode (and under Not).
	req := Request{
		Subject:  Subject{User: "bob"},
		Op:       "service.start",
		Meta:     testMetas["service.start"],
		Resource: NamedResource(Service, "web"),
		Context:  Context{Node: "local"},
	}
	collReq := req
	collReq.Collection = true
	collReq.Resource = KindResource(Service)

	badAllow := Grant{ID: "legacy-allow", Source: GrantDirect, Rules: []Rule{
		{Effect: EffectAllow, Ops: []string{"service.start"}, When: []Cond{PrefixStr("context.node", "loc")}},
	}}
	badNotAllow := Grant{ID: "legacy-not-allow", Source: GrantDirect, Rules: []Rule{
		{Effect: EffectAllow, Ops: []string{"service.start"}, When: []Cond{NotCond(PrefixStr("context.node", "zzz"))}},
	}}
	for _, tc := range []struct {
		name string
		req  Request
		g    Grant
	}{
		{"single allow prefix", req, badAllow},
		{"collection allow prefix", collReq, badAllow},
		{"single allow not(prefix)", req, badNotAllow},
		{"collection allow not(prefix)", collReq, badNotAllow},
	} {
		if d, _ := Evaluate(tc.req, []Grant{tc.g}); d.Allow {
			t.Errorf("%s: expected fail-closed deny, got %+v", tc.name, d)
		}
	}

	// 3. Legacy stored deny rule with context.node+prefix MUST fail closed as
	//    deny (never silently dropped) so a sibling allow cannot bypass it.
	goodAllow := Grant{ID: "ok-allow", Source: GrantDirect, Rules: []Rule{
		{Effect: EffectAllow, Ops: []string{"service.start"}},
	}}
	badDeny := Grant{ID: "legacy-deny", Source: GrantDirect, Rules: []Rule{
		{Effect: EffectDeny, Ops: []string{"service.start"}, When: []Cond{PrefixStr("context.node", "zzz")}},
	}}
	for _, tc := range []struct {
		name string
		req  Request
	}{
		{"single deny+allow", req},
		{"collection deny+allow", collReq},
	} {
		if d, _ := Evaluate(tc.req, []Grant{goodAllow, badDeny}); d.Allow {
			t.Errorf("%s: malformed deny rule was dropped and bypassed by allow: %+v", tc.name, d)
		}
	}

	// 4. Covers must fail closed on legacy context.node+prefix in both held
	//    deny (blocks delegation) and held allow (cannot delegate from it).
	wantRule := []Rule{{Effect: EffectAllow, Ops: []string{"service.start"}}}
	if err := Covers(Subject{User: "bob"}, []Grant{goodAllow, badDeny}, testMetas, wantRule, Window{}, "web"); err == nil {
		t.Error("Covers allowed delegation despite legacy malformed deny rule")
	}
	if err := Covers(Subject{User: "bob"}, []Grant{badAllow}, testMetas, wantRule, Window{}, "web"); err == nil {
		t.Error("Covers allowed delegation from legacy malformed allow rule")
	}
}

func TestAttrSetsQuantifiersByEffect(t *testing.T) {
	bob := Subject{User: "bob"}
	meta := OpMeta{Mode: ModeAuthorized}
	mixed := Resource{
		Kind: Service,
		Name: "plan",
		AttrSets: []map[string]string{
			{"kind": Service, "name": "pub-svc", "plain": "true", "run_user": "bob"},
			{"kind": Service, "name": "secret-svc", "plain": "false", "run_user": "ops"},
		},
	}
	pubOnly := Resource{
		Kind: Service,
		Name: "pub-svc",
		AttrSets: []map[string]string{
			{"kind": Service, "name": "pub-svc", "plain": "true", "run_user": "bob"},
		},
	}

	// 1. Unconditional allow + deny on one service rejects mixed plan, allows pub-only.
	gDenyOne := []Grant{{
		ID: "g1", Source: GrantDirect,
		Rules: []Rule{
			{Effect: EffectAllow, Ops: []string{"service.start"}},
			{Effect: EffectDeny, Ops: []string{"service.start"}, When: []Cond{EqStr("resource.name", "secret-svc")}},
		},
	}}
	if d, _ := Evaluate(Request{Subject: bob, Op: "service.start", Meta: meta, Resource: mixed}, gDenyOne); d.Allow || d.ReasonCode != ReasonDenied {
		t.Fatalf("mixed plan must be denied when any AttrSet matches deny, got %+v", d)
	}
	if d, _ := Evaluate(Request{Subject: bob, Op: "service.start", Meta: meta, Resource: pubOnly}, gDenyOne); !d.Allow {
		t.Fatalf("pub-only must be allowed, got %+v", d)
	}

	// 2. Allow uses universal quantifier: plain==true must NOT match [plain=true, plain=false].
	gAllowPlain := []Grant{{
		ID: "g2", Source: GrantDirect,
		Rules: []Rule{{Effect: EffectAllow, Ops: []string{"service.start"}, When: []Cond{EqStr("resource.plain", "true")}}},
	}}
	if d, _ := Evaluate(Request{Subject: bob, Op: "service.start", Meta: meta, Resource: mixed}, gAllowPlain); d.Allow {
		t.Fatalf("allow plain==true must not match mixed AttrSets, got %+v", d)
	}

	// 3. Deny uses existential quantifier: plain==false matches [plain=true, plain=false].
	gDenyNonPlain := []Grant{{
		ID: "g3", Source: GrantDirect,
		Rules: []Rule{
			{Effect: EffectAllow, Ops: []string{"service.start"}},
			{Effect: EffectDeny, Ops: []string{"service.start"}, When: []Cond{EqStr("resource.plain", "false")}},
		},
	}}
	if d, _ := Evaluate(Request{Subject: bob, Op: "service.start", Meta: meta, Resource: mixed}, gDenyNonPlain); d.Allow || d.ReasonCode != ReasonDenied {
		t.Fatalf("deny plain==false must match mixed AttrSets, got %+v", d)
	}

	// 4. Multiple when conditions in a deny rule must hold on the SAME AttrSet
	//    (no cross-AttrSet stitching).
	gSplitDeny := []Grant{{
		ID: "g4", Source: GrantDirect,
		Rules: []Rule{
			{Effect: EffectAllow, Ops: []string{"service.start"}},
			{Effect: EffectDeny, Ops: []string{"service.start"}, When: []Cond{EqStr("resource.name", "secret-svc"), EqStr("resource.run_user", "bob")}},
		},
	}}
	if d, _ := Evaluate(Request{Subject: bob, Op: "service.start", Meta: meta, Resource: mixed}, gSplitDeny); !d.Allow {
		t.Fatalf("split deny conditions across distinct AttrSets must not stitch into deny, got %+v", d)
	}

	// 5. Missing attribute on deny yields TriUnknown and does not falsely deny.
	gUnknownDeny := []Grant{{
		ID: "g5", Source: GrantDirect,
		Rules: []Rule{
			{Effect: EffectAllow, Ops: []string{"service.start"}},
			{Effect: EffectDeny, Ops: []string{"service.start"}, When: []Cond{EqStr("resource.missing", "x")}},
		},
	}}
	if d, _ := Evaluate(Request{Subject: bob, Op: "service.start", Meta: meta, Resource: mixed}, gUnknownDeny); !d.Allow {
		t.Fatalf("deny with missing attribute (TriUnknown) must not deny allowed request, got %+v", d)
	}

	// 6. Empty AttrSets with non-empty when matches neither allow nor deny.
	empty := Resource{Kind: Service, Name: "empty"}
	if d, _ := Evaluate(Request{Subject: bob, Op: "service.start", Meta: meta, Resource: empty}, gDenyNonPlain); !d.Allow {
		t.Fatalf("deny with non-empty when must not match empty AttrSets, got %+v", d)
	}
	if d, _ := Evaluate(Request{Subject: bob, Op: "service.start", Meta: meta, Resource: empty}, gAllowPlain); d.Allow {
		t.Fatalf("allow with non-empty when must not match empty AttrSets, got %+v", d)
	}
}
