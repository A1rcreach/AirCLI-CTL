package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
)

func TestWebhookHMACAndFormatters(t *testing.T) {
	var gotSig, gotIdem string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("X-Airctl-Signature-256")
		gotIdem = r.Header.Get("X-Airctl-Idempotency-Key")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ch := &Channel{URL: srv.URL, Secret: "topsecret", Format: KindSlack}
	n := notify.Notification{ID: 42, Topic: "node.offline", Severity: "error", Subject: "edge-1"}
	if err := ch.Deliver(context.Background(), n, nil, "idem-42"); err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if gotIdem != "idem-42" {
		t.Fatalf("idempotency header=%q", gotIdem)
	}
	mac := hmac.New(sha256.New, []byte("topsecret"))
	mac.Write(gotBody)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSig != wantSig {
		t.Fatalf("sig=%q want %q", gotSig, wantSig)
	}
}
