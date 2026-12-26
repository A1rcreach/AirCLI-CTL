package backup

import (
	"context"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/backupkit"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

// Target create/update must state enabled explicitly, like policy create/update:
// an omitted (or null) enabled is rejected instead of silently meaning false.
func TestBackupTargetEnabledIsRequired(t *testing.T) {
	t.Parallel()
	repo := backupkit.NewSQLiteStore(t)
	clk := hostfake.NewClock(time.Unix(30000, 0))
	mod := &Module{Store: repo, Sealer: &hostfake.Sealer{}, Clock: clk, IDs: ids.Random{Clock: clk}}

	create := func(raw string) (any, error) {
		t.Helper()
		var p api.BackupTargetCreateParams
		if err := jsonstrict.Decode([]byte(raw), &p); err != nil {
			t.Fatalf("decode %s: %v", raw, err)
		}
		return mod.targets().create(module.TypedCall[api.BackupTargetCreateParams]{Call: canonCall(), Params: &p})
	}
	const base = `{"name":"fs-req","kind":"filesystem","config":{"path":"/tmp/req"},"transfer_mode":"hub_relay","network_scope":"public","conditional_create":"required","retention_lock":{"mode":"none"}`

	for _, raw := range []string{base + "}", base + `,"enabled":null}`} {
		if _, err := create(raw); fault.KindOf(err) != fault.Invalid {
			t.Fatalf("create %s err=%v, want Invalid", raw, err)
		}
	}
	var n int
	if err := repo.Read(context.Background(), func(r port.BackupRepo) error {
		list, err := r.ListBackupTargets()
		n = len(list)
		return err
	}); err != nil || n != 0 {
		t.Fatalf("rejected create must not persist: %d %v", n, err)
	}

	res, err := create(base + `,"enabled":true}`)
	if err != nil {
		t.Fatalf("create enabled=true: %v", err)
	}
	id := res.(api.BackupTargetInfo).ID
	if !repo.MustGetTarget(t, id).Enabled {
		t.Fatal("explicit enabled=true must be stored")
	}
	res, err = create(`{"name":"fs-off","kind":"filesystem","config":{"path":"/tmp/off"},"transfer_mode":"hub_relay","network_scope":"public","conditional_create":"required","retention_lock":{"mode":"none"},"enabled":false}`)
	if err != nil || res.(api.BackupTargetInfo).Enabled {
		t.Fatalf("create enabled=false: %+v %v", res, err)
	}

	update := func(raw string) error {
		t.Helper()
		var p api.BackupTargetUpdateParams
		if err := jsonstrict.Decode([]byte(raw), &p); err != nil {
			t.Fatalf("decode %s: %v", raw, err)
		}
		p.ID = id
		_, err := mod.targets().update(module.TypedCall[api.BackupTargetUpdateParams]{Call: canonCall(), Params: &p})
		return err
	}
	const ubase = `{"name":"fs-req","config":{"path":"/tmp/req"},"secret_action":"keep","transfer_mode":"hub_relay","network_scope":"public","conditional_create":"required","retention_lock":{"mode":"none"}`
	for _, raw := range []string{ubase + "}", ubase + `,"enabled":null}`} {
		if err := update(raw); fault.KindOf(err) != fault.Invalid {
			t.Fatalf("update %s err=%v, want Invalid", raw, err)
		}
	}
	if !repo.MustGetTarget(t, id).Enabled {
		t.Fatal("rejected update must not disable the target")
	}
	if err := update(ubase + `,"enabled":false}`); err != nil {
		t.Fatalf("update enabled=false: %v", err)
	}
	if repo.MustGetTarget(t, id).Enabled {
		t.Fatal("explicit enabled=false must disable the target")
	}
}
