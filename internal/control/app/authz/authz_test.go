package authz

import (
	"context"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// snapshot is a ctl.db stand-in that counts its read transactions and
// fails any read made outside one.
type snapshot struct {
	reads int
	open  bool
	t     *testing.T
}

func (s *snapshot) Read(_ context.Context, fn func(Repo) error) error {
	s.reads++
	s.open = true
	defer func() { s.open = false }()
	return fn(s)
}

func (s *snapshot) Write(context.Context, func(Repo) error) error { panic("a decision never writes") }

func (s *snapshot) in() {
	if !s.open {
		s.t.Fatal("read outside the snapshot")
	}
}

func (s *snapshot) AuthzRevision() (int64, error) { s.in(); return 7, nil }
func (s *snapshot) Account(user string) (port.Account, error) {
	s.in()
	return port.Account{User: user}, nil
}
func (s *snapshot) RolesOf(string) ([]string, error) { s.in(); return []string{"ops"}, nil }
func (s *snapshot) Current([]string) ([]policy.Version, error) {
	s.in()
	return []policy.Version{{Role: "ops", Version: 3, Rules: []policy.Rule{{Ops: []string{"user.list"}}}}}, nil
}

// TestEvaluateSingleSnapshot: the revision, the account, its roles and
// their versions come from one read transaction, and the decision carries
// that revision; the caller's resolved roles do not count.
func TestEvaluateSingleSnapshot(t *testing.T) {
	s := &snapshot{t: t}
	p := &Policy{Store: s}
	c := module.Caller{User: "bob", Roles: []string{"admin"}}
	d, err := p.Authorize(context.Background(), c, api.OpUserList, policy.PublicRead, policy.Resource{})
	if err != nil || !d.Allow || d.Rule != "role:ops@3" || d.Revision != 7 {
		t.Fatalf("decision %+v %v", d, err)
	}
	if s.reads != 1 {
		t.Fatalf("%d read transactions", s.reads)
	}
}

var _ port.UnitOfWork[Repo] = (*snapshot)(nil)
