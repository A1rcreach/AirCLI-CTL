package e2e_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

func credSeal(target, expect string, n int) api.Step {
	b, _ := json.Marshal(api.CredSeal{Generate: &api.CredGenerate{Bytes: n}})
	return api.Step{Intent: api.IntentCredSeal, Target: target, Expect: expect, Payload: b}
}

func credPlan(key string, steps ...api.Step) api.Plan {
	return api.Plan{RequestID: "req-" + key, Key: key, Subject: "creds", Steps: steps}
}

// cred.seal generate writes a systemd-creds ciphertext of a fresh value
// at the layout's path; a second seal needs the current ciphertext's
// sha256 as expect and replaces it; a failing plan removes the new file
// and the directories it made.
func TestCredSealGenerate(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	const f = "/aircreach/.airctl/secrets/creds/airctl/ctl-master.cred"
	var st api.PlanStatus
	if err := w.Daemon(api.OpPlanApply, credPlan("ctl:cred-1", credSeal("airctl/ctl-master", "", 32)), &st); err != nil {
		t.Fatal(err)
	}
	if len(st.Steps) != 1 || len(st.Steps[0].Objects) != 1 || st.Steps[0].Objects[0] != f {
		t.Fatalf("result %+v", st)
	}
	read := func() []byte {
		b, _, err := w.Files.ReadFile(f, 1<<16)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	first := read()
	if v := w.Creds.Decrypt(first); len(v) != 32 {
		t.Fatalf("sealed %d bytes", len(v))
	}
	if err := w.Daemon(api.OpPlanApply, credPlan("ctl:cred-2", credSeal("airctl/ctl-master", "", 32)), nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("seal over an existing credential without expect: %v", err)
	}
	if err := w.Daemon(api.OpPlanApply, credPlan("ctl:cred-3", credSeal("airctl/ctl-master", sha256hex.Sum(first), 32)), nil); err != nil {
		t.Fatal(err)
	}
	second := read()
	if bytes.Equal(first, second) || bytes.Equal(w.Creds.Decrypt(first), w.Creds.Decrypt(second)) {
		t.Fatal("the reseal kept the value")
	}
	// the second step conflicts: the first step's new file and directory go
	err := w.Daemon(api.OpPlanApply, credPlan("ctl:cred-4", credSeal("fresh/one", "", 16), credSeal("airctl/ctl-master", "", 16)), nil)
	if world.Code(err) != api.CodeConflict {
		t.Fatalf("conflicting plan: %v", err)
	}
	if w.Files.M["/aircreach/.airctl/secrets/creds/fresh/one.cred"] != nil || w.Files.M["/aircreach/.airctl/secrets/creds/fresh"] != nil {
		t.Fatal("rollback left the new credential")
	}
	if !bytes.Equal(read(), second) {
		t.Fatal("rollback changed the existing credential")
	}
	for i, bad := range []api.Step{credSeal("../x/y", "", 32), credSeal("airctl", "", 32), credSeal("a/B", "", 32),
		credSeal("a/b", "", 15), credSeal("a/b", "", 65), {Intent: api.IntentCredSeal, Target: "a/b", Payload: json.RawMessage("{}")}} {
		if err := w.Daemon(api.OpPlanApply, credPlan(fmt.Sprintf("ctl:cred-bad-%d", i), bad), nil); world.Code(err) != api.CodeInvalid {
			t.Errorf("%s %s: %v", bad.Target, bad.Payload, err)
		}
	}
}
