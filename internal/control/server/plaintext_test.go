package server

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// The CTL service does not send a plan carrying plaintext over the TCP
// shared-secret link: it refuses before dialing (nothing listens here).
func TestPlaintextNotSentOverTCP(t *testing.T) {
	payload, _ := json.Marshal(api.SecretSeal{Version: 1, Value: []byte("v")})
	d := &Daemon{Link: SharedSecretLink{Addr: "127.0.0.1:1"}}
	_, err := d.Apply(context.Background(), api.Plan{RequestID: "r", Key: "ctl:r", Subject: "x",
		Steps: []api.Step{{Intent: api.IntentSecretSeal, Target: "x", Payload: payload}}})
	if e, ok := err.(*api.Error); !ok || e.Code != api.CodeUnsafe {
		t.Fatalf("plaintext over TCP: %v", err)
	}
	if !(UnixLink{}).Private() || (SharedSecretLink{}).Private() {
		t.Fatal("link privacy")
	}
}
