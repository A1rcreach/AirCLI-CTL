package world

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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
func leaks(t *testing.T, w *World, value []byte, responses [][]byte) []string {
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
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if b, err := os.ReadFile(w.DBPath + suffix); err == nil && has(b) {
			out = append(out, "database"+suffix)
		}
	}
	for i, r := range responses {
		if has(r) {
			out = append(out, "response "+string(rune('0'+i)))
		}
	}
	return out
}

func call(t *testing.T, w *World, user string, op api.Op, params any) []byte {
	t.Helper()
	var raw json.RawMessage
	w.Must(user, op, params, &raw)
	return raw
}

func secretSet(w *World, user, name string, v []byte) error {
	return w.As(user, api.OpSecretSet, api.SecretSetParams{Name: name, Value: append([]byte{}, v...)}, nil)
}

// The full life cycle never lets the value out of the encrypted files:
// set → bind → install → rotate → prune → uninstall → delete.
func TestSecretLifecycleNeverLeaksTheValue(t *testing.T) {
	w := New(t)
	ctx := context.Background()
	first, second := randomValue(t), randomValue(t)
	if err := secretSet(w, "alice", "agent/token", first); err != nil {
		t.Fatal(err)
	}
	cred := "/aircreach/.system/state/secrets/agent/token/1.cred"
	data, fi, err := w.Files.ReadFile(cred, 1<<20)
	if err != nil || fi.Mode != 0o600 || fi.UID != 0 || !bytes.Equal(w.Creds.Decrypt(data), first) {
		t.Fatalf("version file %+v %v", fi, err)
	}
	if fi, err := w.Files.Stat("/aircreach/.system/state/secrets/agent"); err != nil || fi.Mode != 0o700 {
		t.Fatalf("secret dir %+v %v", fi, err)
	}
	if err := create(w, "alice", "agent", func(s *api.ServiceSpec) {
		s.Exec.Argv = []string{"/aircreach/server/agent/run", "-e", "https://panel"}
		s.Credentials = []api.ServiceCredential{{Name: "token", Ref: "secret://agent/token", Deliver: "env:AGENT_TOKEN"}}
	}); err != nil {
		t.Fatal(err)
	}
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "agent"}, nil)
	unit, _, _ := w.UnitFiles.Read("agent.service")
	for _, want := range []string{"LoadCredentialEncrypted=token:" + cred,
		`ExecStart="/usr/local/bin/airctl" "__credexec" "--env" "AGENT_TOKEN=token" "--" "/aircreach/server/agent/run" "-e" "https://panel"`} {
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
	unit, _, _ = w.UnitFiles.Read("agent.service")
	if !strings.Contains(string(unit), "secrets/agent/token/2.cred") {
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
	if err := w.As("alice", api.OpSecretDelete, api.NameParams{Name: "agent/token"}, nil); Code(err) != api.CodeConflict {
		t.Fatalf("delete while bound: %v", err)
	}
	resp = append(resp, call(t, w, "alice", api.OpSecretList, api.Empty{}),
		call(t, w, "alice", api.OpServiceShow, api.NameParams{Name: "agent"}),
		call(t, w, "alice", api.OpServiceUnit, api.NameParams{Name: "agent"}),
		call(t, w, "alice", api.OpAuditExecList, api.AuditExecListParams{Limit: 1000}),
		call(t, w, "alice", api.OpSystemEvents, api.EventsParams{Limit: 1000}))
	w.Must("alice", api.OpServiceUninstall, api.NameParams{Name: "agent"}, nil)
	w.Must("alice", api.OpServiceDelete, api.NameParams{Name: "agent"}, nil)
	w.Must("alice", api.OpSecretDelete, api.NameParams{Name: "agent/token"}, nil)
	for p := range w.Files.M {
		if strings.HasPrefix(p, "/aircreach/.system/state/secrets/") {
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

// The audit hash of a sensitive request does not depend on the value.
func TestSecretAuditHashExcludesTheValue(t *testing.T) {
	w := New(t)
	for _, v := range []string{"first-value", "second-value"} {
		if err := secretSet(w, "alice", "x", []byte(v)); err != nil {
			t.Fatal(err)
		}
		w.Must("alice", api.OpSecretDelete, api.NameParams{Name: "x"}, nil)
	}
	var recs []api.AuditRecord
	w.Must("alice", api.OpAuditExecList, api.AuditExecListParams{Limit: 100}, &recs)
	var sums []string
	for _, r := range recs {
		if r.Op == string(api.OpSecretSet) {
			sums = append(sums, r.Request)
		}
	}
	if len(sums) != 2 || sums[0] != sums[1] {
		t.Fatalf("request hashes %v", sums)
	}
}

func TestSecretRules(t *testing.T) {
	w := New(t)
	if err := secretSet(w, "bob", "x", []byte("v")); Code(err) != api.CodeDenied {
		t.Fatalf("non-admin set: %v", err)
	}
	if err := w.As("bob", api.OpSecretList, api.Empty{}, nil); Code(err) != api.CodeDenied {
		t.Fatalf("non-admin list: %v", err)
	}
	w.Grant("bob", "service.*")
	if err := secretSet(w, "alice", "x", nil); Code(err) != api.CodeInvalid {
		t.Fatalf("empty value: %v", err)
	}
	if err := secretSet(w, "alice", "Bad Name", []byte("v")); Code(err) != api.CodeInvalid {
		t.Fatalf("bad name: %v", err)
	}
	if err := secretSet(w, "alice", "x", []byte("v")); err != nil {
		t.Fatal(err)
	}
	if err := secretSet(w, "alice", "x", []byte("w")); Code(err) != api.CodeConflict {
		t.Fatalf("set existing: %v", err)
	}
	if err := w.As("alice", api.OpSecretRotate, api.SecretSetParams{Name: "nope", Value: []byte("v")}, nil); Code(err) != api.CodeNotFound {
		t.Fatalf("rotate missing: %v", err)
	}
	if err := create(w, "alice", "svc", func(s *api.ServiceSpec) {
		s.Credentials = []api.ServiceCredential{{Name: "c", Ref: "secret://missing"}}
	}); Code(err) != api.CodeNotFound {
		t.Fatalf("reference to a missing secret: %v", err)
	}
	// a failed verification leaves nothing behind
	w.Creds.FailCheck = true
	if err := w.As("alice", api.OpSecretRotate, api.SecretSetParams{Name: "x", Value: []byte("w")}, nil); err == nil {
		t.Fatal("rotation with an undecryptable version succeeded")
	}
	w.Creds.FailCheck = false
	if w.Files.M["/aircreach/.system/state/secrets/x/2.cred"] != nil {
		t.Fatal("failed version file kept")
	}
	var info api.SecretInfo
	w.Must("alice", api.OpSecretShow, api.NameParams{Name: "x"}, &info)
	if info.Current != 1 || len(info.Versions) != 1 {
		t.Fatalf("after failed rotate %+v", info)
	}
}

// Files no stored version accounts for are removed at startup.
func TestSecretOrphansSweptAtStartup(t *testing.T) {
	w := New(t)
	if err := secretSet(w, "alice", "x", []byte("v")); err != nil {
		t.Fatal(err)
	}
	_ = w.Files.EnsureDir("/aircreach/.system/state/secrets/ghost", 0o700, 0, 0)
	_ = w.Files.WriteFile("/aircreach/.system/state/secrets/ghost/1.cred", []byte("x"), 0o600, 0, 0)
	_ = w.Files.WriteFile("/aircreach/.system/state/secrets/x/7.cred", []byte("x"), 0o600, 0, 0)
	w.Restart()
	for _, p := range []string{"ghost/1.cred", "ghost", "x/7.cred"} {
		if w.Files.M["/aircreach/.system/state/secrets/"+p] != nil {
			t.Fatalf("%s not swept", p)
		}
	}
	if w.Files.M["/aircreach/.system/state/secrets/x/1.cred"] == nil {
		t.Fatal("live version swept")
	}
	if n := countEvents(t, w, "secret.orphan_removed", "x/7.cred"); n != 1 {
		t.Fatalf("orphan events %d", n)
	}
}

// A plaintext secret written into a stored contract around the API
// (ctl.db) is refused by install and adopt, never leaked in the error,
// while list and show keep working for every record.
func TestStoredPlaintextSecretRefused(t *testing.T) {
	w := New(t)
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
		r.Spec.Exec.Env = map[string]string{"API_TOKEN": "plaintext-in-the-db"}
		return tx.PutService(r, r.Revision)
	}); err != nil {
		t.Fatal(err)
	}
	var raw json.RawMessage
	err := w.As("alice", api.OpServiceInstall, api.NameParams{Name: "leaky"}, &raw)
	if Code(err) != api.CodeUnsafe || strings.Contains(err.Error(), "plaintext-in-the-db") {
		t.Fatalf("install of an unsafe record: %v", err)
	}
	var list api.ServiceListResult
	w.Must("alice", api.OpServiceList, api.ServiceListParams{}, &list)
	if len(list.Services) != 2 {
		t.Fatalf("list with an unsafe record: %+v", list)
	}
	show(t, w, "alice", "leaky")
}

// The komari-agent shape: a service account that never logs in, its
// token delivered as AGENT_TOKEN from an encrypted credential.
func TestServiceAccountWithCredential(t *testing.T) {
	w := New(t)
	w.Must("alice", api.OpUserCreate, api.UserCreateParams{Name: "komari-agent", Kind: "system"}, nil)
	u, err := w.Accounts.User("komari-agent")
	if err != nil || u.UID >= 1000 || u.Shell != "/usr/sbin/nologin" {
		t.Fatalf("service account %+v %v", u, err)
	}
	for _, op := range []api.Op{api.OpUserEnable, api.OpUserSudoGrant} {
		if err := w.As("alice", op, api.NameParams{Name: "komari-agent"}, nil); Code(err) != api.CodeInvalid {
			t.Fatalf("%s on a service account: %v", op, err)
		}
	}
	if err := secretSet(w, "alice", "komari-agent/token", []byte("panel-token")); err != nil {
		t.Fatal(err)
	}
	if err := create(w, "alice", "komari-agent", func(s *api.ServiceSpec) {
		s.Kind = "agents"
		s.Exec.Argv = []string{"/aircreach/agents/komari-agent/komari-agent", "-e", "https://panel"}
		s.Run = api.RunIdentity{User: "komari-agent", Group: "komari-agent"}
		s.Credentials = []api.ServiceCredential{{Name: "token", Ref: "secret://komari-agent/token", Deliver: "env:AGENT_TOKEN"}}
	}); err != nil {
		t.Fatal(err)
	}
	_ = w.Files.SetOwnerMode("/aircreach/agents/komari-agent", 0o755, 0, 0)
	w.Must("alice", api.OpServiceRunAsApprove, api.ApproveRunAsParams{Name: "komari-agent", User: "komari-agent", Group: "komari-agent", Reason: "agent"}, nil)
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "komari-agent"}, nil)
	unit, _, _ := w.UnitFiles.Read("komari-agent.service")
	for _, want := range []string{"User=komari-agent", "LoadCredentialEncrypted=token:", `"--env" "AGENT_TOKEN=token"`} {
		if !strings.Contains(string(unit), want) {
			t.Fatalf("missing %q:\n%s", want, unit)
		}
	}
	if strings.Contains(string(unit), "panel-token") {
		t.Fatal("token in the unit")
	}
	w.Must("alice", api.OpUserDelete, api.NameParams{Name: "komari-agent"}, nil)
}
