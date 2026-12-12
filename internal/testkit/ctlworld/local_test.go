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

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/dispatch"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/wiring"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/server"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// accounts is a fixed account table: uid 1000 is alice, 1001 is the
// disabled carol.
type accounts struct{ port.AccountRepo }

func (accounts) AccountByUID(uid uint32) (port.Account, error) {
	switch uid {
	case 1000:
		return port.Account{User: "alice", HostUID: 1000}, nil
	case 1001:
		return port.Account{User: "carol", HostUID: 1001, Disabled: true}, nil
	}
	return port.Account{}, fault.New(fault.NotFound, "none")
}

type accountsUoW struct{}

func (accountsUoW) Read(_ context.Context, fn func(port.AccountRepo) error) error {
	return fn(accounts{})
}
func (accountsUoW) Write(_ context.Context, fn func(port.AccountRepo) error) error {
	return fn(accounts{})
}

// Local callers: root is root (not an account); a bound uid is its
// account; an unbound or disabled one is refused.
func TestCTLSockUnboundUIDRejected(t *testing.T) {
	r := &identity.Resolver{Accounts: accountsUoW{}}
	ctx := context.Background()
	if c, err := r.ResolveUID(ctx, 0); err != nil || c.User != identity.Root {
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
	disp := &dispatch.Dispatcher{Ops: ops, Authz: allowUID{}, Audit: log}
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
	if r := call(api.Request{ID: "1", Op: "probe.read", Params: []byte(`{"name":"x"}`)}); !r.OK || r.RequestID == "" {
		t.Fatalf("read over the socket: %+v", r)
	}
	if r := call(api.Request{ID: "2", Op: "probe.write", Params: []byte(`{"name":"x"}`), Token: "t", Via: "web"}); r.Error == nil || r.Error.Code != api.CodeInvalid {
		t.Fatalf("a token on the local socket: %+v", r)
	}
	rs, _ := log.List(context.Background(), 0, 0)
	if len(rs) != 2 || rs[0].User != res.name() {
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
	if r := dial(t, refusing, api.Request{ID: "3", Op: "probe.read", Params: []byte(`{"name":"x"}`)}); r.Error == nil || r.Error.Code != api.CodeDenied {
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
		return module.Caller{}, fault.New(fault.Denied, "uid %d is not bound to an account", uid)
	}
	return module.Caller{User: f.name(), Via: "cli"}, nil
}

type allowUID struct{}

func (allowUID) Authorize(context.Context, module.Caller, module.OpDef, any) (dispatch.Decision, error) {
	return dispatch.Decision{Allow: true, Rule: "test"}, nil
}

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
