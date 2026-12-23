package webhook

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/netguard"
)

func TestWebhookSendHMACAndCustomTemplate(t *testing.T) {
	var gotBody []byte
	var gotTS, gotSig, gotDelivery, gotCustom string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotTS = r.Header.Get("X-AirCreach-Timestamp")
		gotSig = r.Header.Get("X-AirCreach-Signature")
		gotDelivery = r.Header.Get("X-AirCreach-Delivery")
		gotCustom = r.Header.Get("X-Custom")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	sender := &Sender{
		Guard:     netguard.New(netguard.Config{AllowLoopback: true}),
		AllowHTTP: true,
	}
	ch := dn.Channel{
		ID:   "ch-1",
		Name: "ops",
		Kind: dn.ChannelWebhook,
		Config: dn.WebhookConfig{
			URL:             srv.URL,
			Headers:         map[string]string{"X-Custom": "hello"},
			PayloadTemplate: `{"alert":"{{ .title }}","sev":"{{ .severity }}"}`,
		},
	}
	secretBytes, _ := json.Marshal(dn.WebhookSecret{SigningSecret: "top-secret"})
	msg := dn.DeliveryMessage{
		IdempotencyKey: "del-1",
		Timestamp:      1766480000,
		TitleRendered:  `Disk "full" on edge-1`,
		Signal: dn.SignalRecord{
			ID:       "sig-1",
			Origin:   dn.OriginLocal,
			Topic:    "node.disk",
			Severity: dn.Critical,
			State:    dn.StateFiring,
		},
	}

	res, err := sender.Send(context.Background(), ch, secretBytes, msg)
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if res.StatusCode != http.StatusAccepted {
		t.Fatalf("StatusCode = %d, want 202", res.StatusCode)
	}
	if gotTS != "1766480000" || gotDelivery != "del-1" || gotCustom != "hello" {
		t.Fatalf("headers mismatch: ts=%q delivery=%q custom=%q", gotTS, gotDelivery, gotCustom)
	}
	wantSig := "sha256=" + Sign("top-secret", "1766480000", gotBody)
	if gotSig != wantSig {
		t.Fatalf("signature = %q, want %q", gotSig, wantSig)
	}
	var decoded map[string]string
	if err := json.Unmarshal(gotBody, &decoded); err != nil {
		t.Fatalf("body is not valid JSON (%q): %v", string(gotBody), err)
	}
	if decoded["alert"] != msg.TitleRendered || decoded["sev"] != "critical" {
		t.Fatalf("decoded = %#v", decoded)
	}
}

func TestWebhookSendRetryableVsPermanentErrors(t *testing.T) {
	status := http.StatusTooManyRequests
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "15")
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte("rate limited"))
	}))
	defer srv.Close()

	sender := &Sender{
		Guard:     netguard.New(netguard.Config{AllowLoopback: true}),
		AllowHTTP: true,
	}
	ch := dn.Channel{ID: "ch-1", Kind: dn.ChannelWebhook, Config: dn.WebhookConfig{URL: srv.URL}}
	msg := dn.DeliveryMessage{Timestamp: 100, Signal: dn.SignalRecord{ID: "s1", Severity: dn.Warn, State: dn.StateFiring}}

	_, err := sender.Send(context.Background(), ch, nil, msg)
	var derr *dn.DeliveryError
	if !errors.As(err, &derr) || derr.Permanent || derr.RetryAfter != "15" || derr.StatusCode != 429 {
		t.Fatalf("429 error = %#v", err)
	}

	status = http.StatusBadRequest
	_, err = sender.Send(context.Background(), ch, nil, msg)
	derr = nil
	if !errors.As(err, &derr) || !derr.Permanent || derr.StatusCode != 400 {
		t.Fatalf("400 error = %#v", err)
	}
}
