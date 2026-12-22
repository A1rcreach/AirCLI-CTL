package ctlworld

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/authz"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/dispatch"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/wiring"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/server"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Local callers: root is root (not an account); a bound uid is its
// account; an unbound or disabled one is refused.
func TestCTLSockUnboundUIDRejected(t *testing.T) {
	db := openDB(t)
	ctx := context.Background()
	if err := db.Write(ctx, func(tx port.Tx) error {
		if err := tx.PutAccount(port.Account{User: "alice", HostUser: "alice", HostUID: 1000}); err != nil {
			return err
		}
		return tx.PutAccount(port.Account{User: "carol", HostUser: "carol", HostUID: 1001, Disabled: true})
	}); err != nil {
		t.Fatal(err)
	}
	r := &identity.Module{Store: wiring.View(db, func(tx port.Tx) identity.Repo { return tx })}
	if c, err := r.ResolveUID(ctx, 0); err != nil || c.User != "root" {
		t.Fatalf("root: %+v %v", c, err)
	}
	if c, err := r.ResolveUID(ctx, 1000); err != nil || c.User != "alice" || c.Via != "cli" {
		t.Fatalf("bound uid: %+v %v", c, err)
	}
	for _, uid := range []uint32{1001, 4242} {
		if _, err := r.ResolveUID(ctx, uid); !errors.Is(err, fault.Denied) {
			t.Errorf("uid %d: %v", uid, err)
		}
	}
}

// The local socket end to end: 0666, the kernel's peer uid decides the
// caller, every request goes through the dispatcher (and its audit), and
// a delegation token or web confirmation is refused.
func TestCTLLocalSocket(t *testing.T) {
	db := openDB(t)
	ops, err := wiring.Ops(&probe{})
	if err != nil {
		t.Fatal(err)
	}
	log := &audit.Log{Store: wiring.View(db, wiring.AuditRepo), Clock: clock{}}
	pdp := &authz.Policy{Store: allowUIDRepo{}, Clock: clock{}, Metas: probeMetas{}}
	disp := &dispatch.Dispatcher{Ops: ops, PDP: pdp, Audit: log}
	me := uint32(os.Getuid())
	res := fixedResolver{uid: me}
	path := filepath.Join(t.TempDir(), "ctl.sock")
	l, err := server.ListenLocal(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o666 {
		t.Fatalf("socket mode %v %v", st.Mode(), err)
	}
	var n atomic.Int64
	newID := func() string { return fmt.Sprintf("req-%d", n.Add(1)) }
	srv := &server.Local{Resolve: res, Dispatch: disp.Dispatch, NewID: newID}
	go srv.Serve(context.Background(), l)
	call := func(r api.Request) api.Response { return dial(t, path, r) }
	if r := call(api.Request{ID: "1", Op: probeRead, Params: []byte(`{"name":"x"}`)}); !r.OK || r.RequestID == "" {
		t.Fatalf("read over the socket: %+v", r)
	}
	if r := call(api.Request{ID: "2", Op: probeWrite, Params: []byte(`{"name":"x"}`), Token: "t", Via: "web"}); r.Error == nil || r.Error.Code != api.CodeInvalid {
		t.Fatalf("a token on the local socket: %+v", r)
	}
	rs, _ := log.List(context.Background(), 0, 0)
	if len(rs) != 2 || rs[0].Account != res.name() {
		t.Fatalf("audit of the socket call: %+v", rs)
	}
	// an unbound uid is refused before anything is dispatched
	refusing := filepath.Join(t.TempDir(), "refusing.sock")
	l2, err := server.ListenLocal(refusing)
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	go (&server.Local{Resolve: fixedResolver{uid: me, refuse: true}, Dispatch: disp.Dispatch, NewID: newID}).Serve(context.Background(), l2)
	if r := dial(t, refusing, api.Request{ID: "3", Op: probeRead, Params: []byte(`{"name":"x"}`)}); r.Error == nil || r.Error.Code != api.CodeDenied {
		t.Fatalf("unbound uid: %+v", r)
	}
	if rs, _ := log.List(context.Background(), 0, 0); len(rs) != 2 {
		t.Errorf("a refused peer reached the dispatcher: %d records", len(rs))
	}
}

// fixedResolver checks it is asked about the test's own uid.
type fixedResolver struct {
	uid    uint32
	refuse bool
}

func (f fixedResolver) name() string { return "u" }

func (f fixedResolver) ResolveUID(_ context.Context, uid uint32) (module.Caller, error) {
	if uid != f.uid || f.refuse {
		return module.Caller{}, fault.User(fault.Denied, "err.detail.identity.uid_bound_account", map[string]string{"uid": fmt.Sprint(uid)}, "uid %d is not bound to an account", uid)
	}
	return module.Caller{User: f.name(), Via: "cli"}, nil
}

type allowUIDRepo struct{}

func (r allowUIDRepo) Read(_ context.Context, fn func(authz.Repo) error) error  { return fn(r) }
func (r allowUIDRepo) Write(_ context.Context, fn func(authz.Repo) error) error { return fn(r) }
func (allowUIDRepo) AuthzRevision() (int64, error)                              { return 1, nil }
func (allowUIDRepo) Account(u string) (port.Account, error)                     { return port.Account{User: u}, nil }
func (allowUIDRepo) GrantsOf(u string) ([]policy.Grant, error) {
	return []policy.Grant{{ID: "g-admin", Account: u, Source: policy.GrantRole, Role: policy.RoleAdmin}}, nil
}
func (allowUIDRepo) Current([]string) ([]policy.Version, error) { return nil, nil }
func (allowUIDRepo) GroupsOf(string) ([]string, error)          { return nil, nil }
func (allowUIDRepo) AttrsOf(string) (map[string]string, error)  { return nil, nil }

func dial(t *testing.T, path string, r api.Request) api.Response {
	t.Helper()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := api.WriteFrame(c, r); err != nil {
		t.Fatal(err)
	}
	raw, err := api.ReadFrame(c)
	if err != nil {
		t.Fatal(err)
	}
	var out api.Response
	if err := api.DecodeStrict(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}
