package slack

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/netguard"
)

func TestSlackEscapingAndRetryAfter(t *testing.T) {
	t.Parallel()
	var gotBody string
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		if status == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "17")
		}
		w.WriteHeader(status)
	}))
	defer srv.Close()

	sender := &Sender{
		Guard:     netguard.New(netguard.Config{AllowLoopback: true}),
		AllowHTTP: true,
	}
	ch := dn.Channel{ID: "ch-slack", Kind: dn.ChannelSlack, Config: dn.SlackConfig{}}
	sec, _ := json.Marshal(dn.SlackSecret{WebhookURL: srv.URL})
	msg := dn.DeliveryMessage{
		Signal:        dn.SignalRecord{Severity: dn.Error, Topic: "svc.down", NodeID: "n1"},
		TitleRendered: "alert <script> & >",
		BodyRendered:  "a < b & c > d",
	}

	res, err := sender.Send(context.Background(), ch, sec, msg)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("Send failed: res=%+v err=%v", res, err)
	}
	var payload struct{ Text string }
	_ = json.Unmarshal([]byte(gotBody), &payload)
	if !strings.Contains(payload.Text, "&lt;script&gt; &amp; &gt;") {
		t.Fatalf("Slack mrkdwn not escaped: %q", payload.Text)
	}

	status = http.StatusTooManyRequests
	res429, err := sender.Send(context.Background(), ch, sec, msg)
	var derr *dn.DeliveryError
	if !errors.As(err, &derr) || derr.Permanent || res429.RetryAfter != "17" {
		t.Fatalf("expected transient 429 with Retry-After=17, got res=%+v err=%v", res429, err)
	}
}

func TestSlackErrorNeverLeaksWebhookSecretAndReusesClient(t *testing.T) {
	t.Parallel()
	secretPath := "T00000000/B00000000/SUPER_SECRET_SLACK_TOKEN"
	// Point to an unreachable loopback port (connection refused) and SSRF-blocked host.
	sender := &Sender{Guard: netguard.New(netguard.Config{AllowLoopback: false})}
	ch := dn.Channel{ID: "ch-slack", Kind: dn.ChannelSlack, Config: dn.SlackConfig{}}
	sec, _ := json.Marshal(dn.SlackSecret{WebhookURL: "https://127.0.0.1:1/services/" + secretPath})
	msg := dn.DeliveryMessage{Signal: dn.SignalRecord{Severity: dn.Error, Topic: "svc.down"}, TitleRendered: "boom"}

	_, err := sender.Send(context.Background(), ch, sec, msg)
	if err == nil {
		t.Fatal("expected SSRF error")
	}
	if strings.Contains(err.Error(), "SUPER_SECRET_SLACK_TOKEN") || strings.Contains(err.Error(), secretPath) {
		t.Fatalf("Slack error leaked secret path: %q", err.Error())
	}
	c1, c2 := sender.httpClient(), sender.httpClient()
	if c1 != c2 {
		t.Fatal("expected Slack Sender to reuse a single *http.Client")
	}
}
