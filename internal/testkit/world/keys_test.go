package world

import (
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// A key pair generated before its operation was journaled (a crash in
// between) is removed at startup; a recorded pair stays.
func TestGeneratedKeyOrphansSweptAtStartup(t *testing.T) {
	w := New(t)
	var res api.SSHKeyGenerateResult
	w.Must("alice", api.OpSSHKeyGenerate, api.SSHKeyGenerateParams{User: "bob", Name: "kept"}, &res)
	dir := "/aircreach/.system/state/generated-keys/bob/"
	orphan := dir + "lost-20260101T000000"
	_ = w.Files.WriteFile(orphan, []byte("PRIVATE"), 0o600, 0, 0)
	_ = w.Files.WriteFile(orphan+".pub", []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKNQ9fm0VAV1aGQ8nqd6KZkTwXxXQJ3NP4M5nIr4E8pz lost\n"), 0o644, 0, 0)
	_ = w.Files.WriteFile(dir+"half.pub", []byte("x"), 0o644, 0, 0)
	w.Restart()
	for _, p := range []string{orphan, orphan + ".pub", dir + "half.pub"} {
		if w.Files.M[p] != nil {
			t.Fatalf("%s not swept", p)
		}
	}
	if w.Files.M[res.PrivatePath] == nil || w.Files.M[res.PrivatePath+".pub"] == nil {
		t.Fatal("recorded pair swept")
	}
	if n := countEvents(t, w, "sshkey.orphan_removed", "bob"); n != 3 {
		t.Fatalf("orphan events %d", n)
	}
}
