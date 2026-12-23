package e2e_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"os"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	ctlport "github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

func randomValue(t *testing.T) []byte {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return []byte(hex.EncodeToString(b)) // printable, high entropy
}

// leaks reports where value (or its base64/hex) occurs outside .cred files.
func leaks(t *testing.T, w *world.World, value []byte, responses [][]byte) []string {
	t.Helper()
	forms := [][]byte{value, []byte(base64.StdEncoding.EncodeToString(value)), []byte(hex.EncodeToString(value))}
	has := func(b []byte) bool {
		for _, f := range forms {
			if bytes.Contains(b, f) {
				return true
			}
		}
		return false
	}
	var out []string
	for p := range w.Files.M {
		if b, fi, err := w.Files.ReadFile(p, 1<<30); err == nil && !fi.IsDir && !strings.HasSuffix(p, ".cred") && has(b) {
			out = append(out, "file "+p)
		}
	}
	for _, db := range []string{w.DBPath, w.CTLDBPath} {
		for _, suffix := range []string{"", "-wal", "-shm"} {
			if b, err := os.ReadFile(db + suffix); err == nil && has(b) {
				out = append(out, db+suffix)
			}
		}
	}
	for i, r := range responses {
		if has(r) {
			out = append(out, "response "+string(rune('0'+i)))
		}
	}
	return out
}

func call(t *testing.T, w *world.World, user string, op api.Op, params any) []byte {
	t.Helper()
	var raw json.RawMessage
	w.Must(user, op, params, &raw)
	return raw
}

func secretSet(w *world.World, user, name string, v []byte) error {
	return w.As(user, api.OpSecretSet, api.SecretSetParams{Name: name, Value: append([]byte{}, v...)}, nil)
}

// The full life cycle never lets the value out of the encrypted files:
// set → bind → install → rotate → prune → uninstall → delete.
func TestSecretLifecycleNeverLeaksTheValue(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	ctx := context.Background()
	first, second := randomValue(t), randomValue(t)
	if err := secretSet(w, "alice", "agent/token", first); err != nil {
		t.Fatal(err)
	}
	cred := "/aircreach/.airctl/secrets/services/agent/token/1.cred"
	data, fi, err := w.Files.ReadFile(cred, 1<<20)
	if err != nil || fi.Mode != 0o600 || fi.UID != 0 || !bytes.Equal(w.Creds.Decrypt(data), first) {
		t.Fatalf("version file %+v %v", fi, err)
	}
	if fi, err := w.Files.Stat("/aircreach/.airctl/secrets/services/agent"); err != nil || fi.Mode != 0o700 {
		t.Fatalf("secret dir %+v %v", fi, err)
	}
	if err := create(w, "alice", "agent", func(s *api.ServiceSpec) {
		s.Runtime.Systemd.Exec.Argv = []string{"/aircreach/services/agent/run", "-e", "https://panel"}
		s.Runtime.Systemd.Credentials = []api.ServiceCredential{{Name: "token", Ref: "secret://agent/token", Deliver: "env:AGENT_TOKEN"}}
	}); err != nil {
		t.Fatal(err)
	}
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "agent"}, nil)
	unit, _, _ := w.UnitFiles.Read("agent.service")
	for _, want := range []string{"LoadCredentialEncrypted=token:" + cred,
		`ExecStart="/usr/local/bin/airctl" "__credexec" "--env" "AGENT_TOKEN=token" "--" "/aircreach/services/agent/run" "-e" "https://panel"`} {
		if !strings.Contains(string(unit), want) {
			t.Fatalf("missing %q:\n%s", want, unit)
		}
	}
	if d := fields(plan(t, w, "alice", "agent"), "agent"); len(d) != 0 {
		t.Fatalf("launcher seen as drift: %+v", d)
	}
	var resp [][]byte
	resp = append(resp, call(t, w, "alice", api.OpSecretShow, api.NameParams{Name: "agent/token"}))
	if err := w.As("alice", api.OpSecretRotate, api.SecretSetParams{Name: "agent/token", Value: append([]byte{}, second...)}, nil); err != nil {
		t.Fatal(err)
	}
	if unit, _, _ := w.UnitFiles.Read("agent.service"); !strings.Contains(string(unit), "secrets/services/agent/token/1.cred") {
		t.Fatalf("the rotation request re-delivered itself:\n%s", unit)
	}
	if err := w.CTL.Redeliveries.Resume(context.Background()); err != nil {
		t.Fatal(err)
	}
	unit, _, _ = w.UnitFiles.Read("agent.service")
	if !strings.Contains(string(unit), "secrets/services/agent/token/2.cred") {
		t.Fatalf("rotation did not redeliver:\n%s", unit)
	}
	if r := show(t, w, "alice", "agent"); r.Stale {
		t.Fatal("service stale after rotation")
	}
	var info api.SecretInfo
	w.Must("alice", api.OpSecretShow, api.NameParams{Name: "agent/token"}, &info)
	if info.Current != 2 || len(info.Versions) != 2 || info.Versions[0].State != "retiring" || strings.Join(info.Bindings, ",") != "agent/token" || info.Ref != "secret://agent/token" {
		t.Fatalf("after rotate %+v", info)
	}
	w.Must("alice", api.OpSecretPrune, api.NameParams{Name: "agent/token"}, nil)
	if w.Files.M[cred] != nil {
		t.Fatal("pruned version file kept")
	}
	if err := w.As("alice", api.OpSecretDelete, api.NameParams{Name: "agent/token"}, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("delete while bound: %v", err)
	}
	resp = append(resp, call(t, w, "alice", api.OpSecretList, api.Empty{}),
		call(t, w, "alice", api.OpServiceShow, api.NameParams{Name: "agent"}),
		call(t, w, "alice", api.OpServiceUnit, api.NameParams{Name: "agent"}),
		call(t, w, "alice", api.OpAuditExecList, api.AuditQuery{Limit: 500}),
		call(t, w, "alice", api.OpSystemEvents, api.EventsParams{Limit: 1000}))
	w.Must("alice", api.OpServiceUninstall, api.ServiceUninstallParams{Name: "agent"}, nil)
	w.Must("alice", api.OpServiceDelete, api.NameParams{Name: "agent"}, nil)
	w.Must("alice", api.OpSecretDelete, api.NameParams{Name: "agent/token"}, nil)
	for p := range w.Files.M {
		if strings.HasPrefix(p, "/aircreach/.airctl/secrets/services/") {
			t.Fatalf("left behind: %s", p)
		}
	}
	w.Pass(ctx)
	for _, v := range [][]byte{first, second} {
		if l := leaks(t, w, v, resp); len(l) > 0 {
			t.Fatalf("secret value found in %v", l)
		}
	}
}

// The audit hash of a sensitive request does not depend on the value:
// neither the control service's record of secret.set nor the host agent's record
// of the plan carrying it (Plan.Redacted) changes with the value.
func TestSecretAuditHashExcludesTheValue(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	for _, v := range []string{"first-value", "second-value"} {
		if err := secretSet(w, "alice", "x", []byte(v)); err != nil {
			t.Fatal(err)
		}
		w.Must("alice", api.OpSecretDelete, api.NameParams{Name: "x"}, nil)
	}
	recs := w.AuthzAudit("alice", api.AuditQuery{Limit: 200})
	var sums []string
	for _, r := range recs {
		if r.Op == string(api.OpSecretSet) && r.Phase == "intent" {
			sums = append(sums, r.Request)
		}
	}
	if len(sums) != 2 || sums[0] != sums[1] {
		t.Fatalf("request hashes %v", sums)
	}
	var p api.Plan
	_ = json.Unmarshal([]byte(`{"request_id":"r","idempotency_key":"k","subject":"x","steps":[{"intent":"secret.version.seal","target":"x","payload":{"version":1,"value":"Zmlyc3QtdmFsdWU="}}]}`), &p)
	red, _ := json.Marshal(p.Redacted())
	if bytes.Contains(red, []byte("Zmlyc3QtdmFsdWU=")) {
		t.Fatalf("redacted plan carries the value: %s", red)
	}
}

func TestSecretRules(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	if err := secretSet(w, "bob", "x", []byte("v")); world.Code(err) != api.CodeDenied {
		t.Fatalf("non-admin set: %v", err)
	}
	if err := w.As("bob", api.OpSecretList, api.Empty{}, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("non-admin list: %v", err)
	}
	w.Permit("bob", "service.*")
	if err := secretSet(w, "alice", "x", nil); world.Code(err) != api.CodeInvalid {
		t.Fatalf("empty value: %v", err)
	}
	if err := secretSet(w, "alice", "Bad Name", []byte("v")); world.Code(err) != api.CodeInvalid {
		t.Fatalf("bad name: %v", err)
	}
	if err := secretSet(w, "alice", "x", []byte("v")); err != nil {
		t.Fatal(err)
	}
	if err := secretSet(w, "alice", "x", []byte("w")); world.Code(err) != api.CodeConflict {
		t.Fatalf("set existing: %v", err)
	}
	if err := w.As("alice", api.OpSecretRotate, api.SecretSetParams{Name: "nope", Value: []byte("v")}, nil); world.Code(err) != api.CodeNotFound {
		t.Fatalf("rotate missing: %v", err)
	}
	if err := create(w, "alice", "svc", func(s *api.ServiceSpec) {
		s.Runtime.Systemd.Credentials = []api.ServiceCredential{{Name: "c", Ref: "secret://missing"}}
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.As("alice", api.OpServiceInstall, api.NameParams{Name: "svc"}, nil); world.Code(err) != api.CodeNotFound {
		t.Fatalf("install with a reference to a missing secret: %v", err)
	}
	// a failed verification leaves nothing behind
	w.Creds.FailCheck = true
	if err := w.As("alice", api.OpSecretRotate, api.SecretSetParams{Name: "x", Value: []byte("w")}, nil); err == nil {
		t.Fatal("rotation with an undecryptable version succeeded")
	}
	w.Creds.FailCheck = false
	if w.Files.M["/aircreach/.airctl/secrets/services/x/2.cred"] != nil {
		t.Fatal("failed version file kept")
	}
	var info api.SecretInfo
	w.Must("alice", api.OpSecretShow, api.NameParams{Name: "x"}, &info)
	if info.Current != 1 || len(info.Versions) != 1 {
		t.Fatalf("after failed rotate %+v", info)
	}
}

func TestStoredPlaintextSecretRefused(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	if err := create(w, "alice", "leaky", nil); err != nil {
		t.Fatal(err)
	}
	if err := create(w, "alice", "fine", nil); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := w.CTLDB.Write(ctx, func(tx ctlport.Tx) error {
		r, err := tx.GetService("leaky")
		if err != nil {
			return err
		}
		r.Spec.Runtime.Systemd.Exec.Env = map[string]string{"API_TOKEN": "plaintext-in-the-db"}
		return tx.PutService(r, r.Revision)
	}); err != nil {
		t.Fatal(err)
	}
	var raw json.RawMessage
	err := w.As("alice", api.OpServiceInstall, api.NameParams{Name: "leaky"}, &raw)
	if world.Code(err) != api.CodeSafetyCheck || strings.Contains(err.Error(), "plaintext-in-the-db") {
		t.Fatalf("install of an unsafe record: %v", err)
	}
	var list api.ServiceListResult
	w.Must("alice", api.OpServiceList, api.Empty{}, &list)
	if len(list.Services) != 2 {
		t.Fatalf("list with an unsafe record: %+v", list)
	}
	show(t, w, "alice", "leaky")
}

// The probe-agent shape: a service account that never logs in, its
// token delivered as AGENT_TOKEN from an encrypted credential.
func TestServiceAccountWithCredential(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Must("alice", api.OpHostUserCreate, api.UserCreateParams{Name: "probe-agent", Kind: "system"}, nil)
	u, err := w.Accounts.User("probe-agent")
	if err != nil || u.UID >= 1000 || u.Shell != "/usr/sbin/nologin" {
		t.Fatalf("service account %+v %v", u, err)
	}
	for _, op := range []api.Op{api.OpHostUserEnable, api.OpHostUserSudoGrant} {
		if err := w.As("alice", op, api.NameParams{Name: "probe-agent"}, nil); world.Code(err) != api.CodeInvalid {
			t.Fatalf("%s on a service account: %v", op, err)
		}
	}
	if err := secretSet(w, "alice", "probe-agent/token", []byte("panel-token")); err != nil {
		t.Fatal(err)
	}
	if err := create(w, "alice", "probe-agent", func(s *api.ServiceSpec) {
		s.Runtime.Systemd.Exec.Argv = []string{"/aircreach/services/probe-agent/probe-agent", "-e", "https://panel"}
		s.Runtime.Systemd.Run = api.RunIdentity{User: "probe-agent", Group: "probe-agent"}
		s.Runtime.Systemd.Credentials = []api.ServiceCredential{{Name: "token", Ref: "secret://probe-agent/token", Deliver: "env:AGENT_TOKEN"}}
	}); err != nil {
		t.Fatal(err)
	}
	_ = w.Files.SetOwnerMode("/aircreach/services/probe-agent", 0o755, 0, 0)
	w.Must("alice", api.OpServiceRunAsGrant, api.GrantRunAsParams{Name: "probe-agent", User: "probe-agent", Group: "probe-agent", Reason: "agent"}, nil)
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "probe-agent"}, nil)
	unit, _, _ := w.UnitFiles.Read("probe-agent.service")
	for _, want := range []string{"User=probe-agent", "LoadCredentialEncrypted=token:", `"--env" "AGENT_TOKEN=token"`} {
		if !strings.Contains(string(unit), want) {
			t.Fatalf("missing %q:\n%s", want, unit)
		}
	}
	if strings.Contains(string(unit), "panel-token") {
		t.Fatal("token in the unit")
	}
	w.Must("alice", api.OpHostUserDelete, api.NameParams{Name: "probe-agent"}, nil)
}
