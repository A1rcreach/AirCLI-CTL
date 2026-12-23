package e2e_test

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"strings"
	"sync"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// The audit query filters on the server: every record a page returns
// matches every filter, newest first.
func TestAuditFilters(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	for range 3 {
		w.Must("bob", api.OpServiceList, api.Empty{}, nil)
		_ = w.As("bob", api.OpSystemConfigShow, api.Empty{}, nil) // denied
	}
	all := w.AuthzAudit("alice", api.AuditQuery{Limit: api.AuditPageMax})
	if len(all) == 0 {
		t.Fatal("no records")
	}
	var deny string
	for _, r := range all {
		if r.Account == "bob" && r.Op == string(api.OpSystemConfigShow) && r.Phase == "intent" {
			deny = r.Decision
		}
	}
	if deny == "" || deny == "allow" {
		t.Fatalf("no denied intent of bob: %q", deny)
	}
	mid := all[len(all)/2].TS
	cases := []struct {
		q  api.AuditQuery
		ok func(api.DecisionRecord) bool
	}{
		{api.AuditQuery{Account: "bob"}, func(r api.DecisionRecord) bool { return r.Account == "bob" }},
		{api.AuditQuery{Op: string(api.OpServiceList)}, func(r api.DecisionRecord) bool { return r.Op == string(api.OpServiceList) }},
		{api.AuditQuery{Op: "system."}, func(r api.DecisionRecord) bool { return strings.HasPrefix(r.Op, "system.") }},
		{api.AuditQuery{Kind: "intent"}, func(r api.DecisionRecord) bool { return r.Phase == "intent" }},
		{api.AuditQuery{Kind: "result", Account: "bob"}, func(r api.DecisionRecord) bool { return r.Phase == "result" && r.Account == "bob" }},
		{api.AuditQuery{Outcome: deny}, func(r api.DecisionRecord) bool { return r.Decision == deny || r.Outcome == deny }},
		{api.AuditQuery{Since: mid}, func(r api.DecisionRecord) bool { return r.TS >= mid }},
		{api.AuditQuery{Until: mid + 1}, func(r api.DecisionRecord) bool { return r.TS < mid+1 }},
	}
	for _, c := range cases {
		c.q.Limit = api.AuditPageMax
		got := w.AuthzAudit("alice", c.q)
		if len(got) == 0 {
			t.Errorf("%+v: no records", c.q)
		}
		for i, r := range got {
			if !c.ok(r) {
				t.Errorf("%+v: record %+v", c.q, r)
			}
			if i > 0 && got[i-1].Seq <= r.Seq {
				t.Errorf("%+v: not newest first at %d", c.q, i)
			}
		}
	}
	execs := w.ExecAudit("alice", api.AuditQuery{Op: string(api.OpServiceList), Limit: api.AuditPageMax})
	for _, r := range execs {
		if r.Op != string(api.OpServiceList) {
			t.Errorf("exec record %+v", r)
		}
	}
}

// Paging walks the matching records once each, newest first, while other
// requests keep writing; a cursor holds only for the filters it came with;
// a page is 1..500 records, 100 unless asked.
func TestAuditPaging(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	for range 60 {
		w.Must("bob", api.OpServiceList, api.Empty{}, nil)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_ = w.As("bob", api.OpServiceList, api.Empty{}, nil)
			}
		}
	}()
	q := api.AuditQuery{Account: "bob", Op: string(api.OpServiceList), Kind: "intent", Limit: 7}
	var first api.AuditAuthzListResult
	w.Must("alice", api.OpAuditAuthzList, q, &first)
	top := first.Records[0].Seq
	seen := map[int64]bool{}
	last := top + 1
	page := first
	for pages := 0; ; pages++ {
		for _, r := range page.Records {
			if seen[r.Seq] || r.Seq >= last {
				t.Fatalf("record %d again or out of order (after %d)", r.Seq, last)
			}
			seen[r.Seq], last = true, r.Seq
		}
		if page.NextCursor == "" {
			break
		}
		q.Cursor = page.NextCursor
		page = api.AuditAuthzListResult{}
		w.Must("alice", api.OpAuditAuthzList, q, &page)
	}
	close(stop)
	wg.Wait()
	if len(seen) < 60 {
		t.Fatalf("paged %d records of at least 60", len(seen))
	}
	for s := range seen {
		if s > top {
			t.Fatalf("a record written after the first page (%d > %d)", s, top)
		}
	}
	stale := q
	stale.Op = string(api.OpServiceShow)
	stale.Cursor = first.NextCursor
	if c := world.Code(w.As("alice", api.OpAuditAuthzList, stale, nil)); c != api.CodeInvalid {
		t.Errorf("a cursor of other filters: %s", c)
	}
	if c := world.Code(w.As("alice", api.OpAuditAuthzList, api.AuditQuery{Cursor: "garbage"}, nil)); c != api.CodeInvalid {
		t.Errorf("a garbage cursor: %s", c)
	}
	if c := world.Code(w.As("alice", api.OpAuditAuthzList, api.AuditQuery{Limit: api.AuditPageMax + 1}, nil)); c != api.CodeInvalid {
		t.Errorf("limit %d: %s", api.AuditPageMax+1, c)
	}
	if c := world.Code(w.As("alice", api.OpAuditExecList, api.AuditQuery{Kind: "phase"}, nil)); c != api.CodeInvalid {
		t.Errorf("an unknown kind: %s", c)
	}
	if got := w.AuthzAudit("alice", api.AuditQuery{}); len(got) != api.AuditPageDefault {
		t.Errorf("a default page of %d", len(got))
	}
	var ex api.AuditExecListResult
	w.Must("alice", api.OpAuditExecList, api.AuditQuery{Limit: 2}, &ex)
	if len(ex.Records) != 2 || ex.NextCursor == "" {
		t.Fatalf("exec page: %d %q", len(ex.Records), ex.NextCursor)
	}
	var ex2 api.AuditExecListResult
	w.Must("alice", api.OpAuditExecList, api.AuditQuery{Limit: 2, Cursor: ex.NextCursor}, &ex2)
	if len(ex2.Records) == 0 || ex2.Records[0].Seq >= ex.Records[1].Seq {
		t.Fatalf("exec next page: %+v", ex2.Records)
	}
}
