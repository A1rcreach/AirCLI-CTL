package e2e_test

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// The host agent accepts a plan carrying secret plaintext only on the unix
// link: on the TCP link (mutual TLS) it refuses it with AIR-SAFETY-CHECK before
// any step runs, and a plan without plaintext still goes through.
func TestPlaintextRefusedOverTCPLink(t *testing.T) {
	t.Parallel()
	w := world.NewWith(t, world.Options{TCPLink: true})
	if err := secretSet(w, "alice", "x", []byte("tcp-value")); world.Code(err) != api.CodeSafetyCheck {
		t.Fatalf("secret.set over the TCP link: %v", err)
	}
	if w.Files.M["/aircreach/.airctl/secrets/services/x/1.cred"] != nil {
		t.Fatal("version file written")
	}
	var info api.SecretInfo
	if err := w.As("alice", api.OpSecretShow, api.NameParams{Name: "x"}, &info); world.Code(err) != api.CodeNotFound {
		t.Fatalf("secret recorded: %v %+v", err, info)
	}
	if l := leaks(t, w, []byte("tcp-value"), nil); len(l) > 0 {
		t.Fatalf("value found in %v", l)
	}
	if err := create(w, "alice", "svc", nil); err != nil {
		t.Fatal(err)
	}
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "svc"}, nil)
}
