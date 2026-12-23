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
