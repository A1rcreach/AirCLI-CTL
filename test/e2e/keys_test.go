package e2e_test

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// The ssh.keys.* floor refuses reserved users, a malformed key or
// fingerprint, a generated key commented for another user, and a cleanup
// with a payload.
func TestKeysPlanFloor(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	for i, s := range []api.Step{
		hostStep(api.IntentSSHKeysApply, "root", api.SSHKeysDelta{Add: []string{keyA}}),
		hostStep(api.IntentSSHKeysApply, "bob", api.SSHKeysDelta{Add: []string{"ssh-ed25519 AAAA x"}}),
		hostStep(api.IntentSSHKeysApply, "bob", api.SSHKeysDelta{Remove: []string{"MD5:xx"}}),
		hostStep(api.IntentSSHKeysGenerate, "bob", api.SSHKeysGenerate{File: "k-1", Comment: "alice@airctl-k"}),
		hostStep(api.IntentSSHKeysGenerate, "bob", api.SSHKeysGenerate{File: "../k", Comment: "bob@airctl-k"}),
		hostStep(api.IntentSSHKeysCleanup, "bob", api.SSHKeysDelta{}),
	} {
		if err := w.Daemon(api.OpPlanApply, unitPlan("ctl:keys-floor", s), nil); err == nil {
			t.Errorf("case %d applied", i)
		}
	}
}

// A key change applies only to the authorized_keys the control service read:
// a stale digest is a conflict and nothing changes.
func TestKeysApplyChecksDigest(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	s := hostStep(api.IntentSSHKeysApply, "bob", api.SSHKeysDelta{Add: []string{keyA}})
	s.Expect = "0000"
	if got := world.Code(w.Daemon(api.OpPlanApply, unitPlan("ctl:keys-stale", s), nil)); got != api.CodeConflict {
		t.Fatalf("stale digest: %s", got)
	}
	var keys []api.SSHKeyInfo
	w.Must("alice", api.OpSSHKeyList, api.SSHKeyListParams{User: "bob"}, &keys)
	if len(keys) != 0 {
		t.Fatalf("keys %+v", keys)
	}
}

// generate goes through one plan: the private half stays in root's
// directory, the public half is authorized and recorded; cleanup deletes
// the private halves and keeps the records.
func TestKeyGenerateAndCleanup(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	var res api.SSHKeyGenerateResult
	w.Must("alice", api.OpSSHKeyGenerate, api.SSHKeyGenerateParams{User: "bob", Name: "deploy"}, &res)
	if res.Fingerprint == "" || res.PrivatePath == "" || w.Files.M[res.PrivatePath] == nil {
		t.Fatalf("generated %+v", res)
	}
	var keys []api.SSHKeyInfo
	w.Must("alice", api.OpSSHKeyList, api.SSHKeyListParams{User: "bob"}, &keys)
	if len(keys) != 1 || keys[0].Fingerprint != res.Fingerprint || !keys[0].Managed || keys[0].Name != "deploy" || !keys[0].Live {
		t.Fatalf("keys %+v", keys)
	}
	w.Must("alice", api.OpSSHKeyPrune, api.UserParams{User: "bob"}, nil)
	if w.Files.M[res.PrivatePath] != nil {
		t.Fatal("private key kept")
	}
	w.Must("alice", api.OpSSHKeyList, api.SSHKeyListParams{User: "bob"}, &keys)
	if len(keys) != 1 || !keys[0].Managed {
		t.Fatalf("after cleanup %+v", keys)
	}
}

// Deleting a user deletes its key records with its account record: a new
// user of the same name inherits none.
func TestUserDeleteDropsKeys(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Must("alice", api.OpHostUserCreate, api.UserCreateParams{Name: "carol", Kind: "human"}, nil)
	w.Must("alice", api.OpSSHKeyAdd, api.SSHKeyAddParams{User: "carol", PublicKey: keyA, Name: "laptop"}, nil)
	w.Must("alice", api.OpHostUserDelete, api.NameParams{Name: "carol"}, nil)
	w.Must("alice", api.OpHostUserCreate, api.UserCreateParams{Name: "carol", Kind: "human"}, nil)
	var keys []api.SSHKeyInfo
	w.Must("alice", api.OpSSHKeyList, api.SSHKeyListParams{User: "carol"}, &keys)
	for _, k := range keys {
		if k.Managed {
			t.Fatalf("record survived the user: %+v", keys)
		}
	}
}
