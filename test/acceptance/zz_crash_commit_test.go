//go:build harness

package acceptance

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// The CTL service dies at ctl.plan:commit: the plan of a service write is
// committed on the machine but the pending business change is not yet
// finished in ctl.db. The restarted service settles it: the record has the
// change once, and the request is audited ok.
func TestCR_CTLFinishesPendingAtCommit(t *testing.T) {
	ctx := context.Background()
	m := units(t)
	ctlUp := func() {
		_ = m.ResetFailed(ctx, ctlServiceUnit)
		if _, err := m.Restart(ctx, ctlServiceUnit); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 100; i++ {
			if as("adm1", "identity", "whoami").Code == 0 {
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
		t.Fatal("the CTL service did not come back")
	}
	must("install", "-m", "0755", filepath.Join(binDir, "airctl-crash"), ctlServiceBin)
	ctlUp()
	defer func() {
		must("install", "-m", "0755", filepath.Join(binDir, "airctl"), ctlServiceBin)
		ctlUp()
	}()
	q("service", "create", "crcommit", "--kind", "server", "--exec", "/usr/bin/sleep", "--exec", "infinity")
	defer q("service", "delete", "crcommit")
	show := func() api.ServiceShowResult {
		var res api.ServiceShowResult
		r := as("adm1", "service", "show", "crcommit")
		if err := json.Unmarshal([]byte(r.Out), &res); err != nil {
			t.Fatalf("service show: %v\n%s", err, r)
		}
		return res
	}
	before := show()
	if err := os.WriteFile(crashFile, []byte("ctl.plan:commit"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := as("adm1", "service", "set-desired", "crcommit", "--policy", "apply", "--yes")
	_ = os.Remove(crashFile)
	if r.Code == 0 {
		t.Fatalf("the request succeeded although the CTL service died at ctl.plan:commit: %s", r)
	}
	ctlUp()
	var after api.ServiceShowResult
	for i := 0; i < 50; i++ {
		if after = show(); after.Spec.Desired.Policy == "apply" {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if after.Spec.Desired.Policy != "apply" || after.Info.Revision != before.Info.Revision+1 {
		t.Fatalf("pending change not finished once: before rev %d, after %+v", before.Info.Revision, after.Info)
	}
}
