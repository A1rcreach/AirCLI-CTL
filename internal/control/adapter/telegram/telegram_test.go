package telegram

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

func TestTelegramHTMLAndJSONRetryAfter(t *testing.T) {
	t.Parallel()
	var gotBody string
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(status)
		if status == http.StatusTooManyRequests {
			_, _ = w.Write([]byte("{\"ok\":false,\"description\":\"Too Many Requests\",\"parameters\":{\"retry_after\":42}}"))
		}
	}))
	defer srv.Close()

	sender := &Sender{
		Guard:     netguard.New(netguard.Config{AllowLoopback: true}),
		BaseURL:   srv.URL,
		AllowHTTP: true,
	}
	ch := dn.Channel{ID: "ch-tg", Kind: dn.ChannelTelegram, Config: dn.TelegramConfig{ChatID: "-100123"}}
	sec, _ := json.Marshal(dn.TelegramSecret{BotToken: "123:ABC"})
	msg := dn.DeliveryMessage{
		Signal:        dn.SignalRecord{Severity: dn.Critical, Topic: "disk.full", NodeID: "edge-1"},
		TitleRendered: "disk <b>full</b> & hot",
	}

	res, err := sender.Send(context.Background(), ch, sec, msg)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("Send failed: res=%+v err=%v", res, err)
	}
	var payload struct{ Text string }
	_ = json.Unmarshal([]byte(gotBody), &payload)
	if !strings.Contains(payload.Text, "&lt;b&gt;full&lt;/b&gt; &amp; hot") {
		t.Fatalf("Telegram HTML not escaped: %q", payload.Text)
	}

	status = http.StatusTooManyRequests
	res429, err := sender.Send(context.Background(), ch, sec, msg)
	var derr *dn.DeliveryError
	if !errors.As(err, &derr) || derr.Permanent || res429.RetryAfter != "42" {
		t.Fatalf("expected transient 429 with parameters.retry_after=42, got res=%+v err=%v", res429, err)
	}
}

func TestTelegramErrorNeverLeaksBotTokenAndReusesClient(t *testing.T) {
	t.Parallel()
	botToken := "987654321:SUPER_SECRET_TELEGRAM_TOKEN"
	sender := &Sender{
		Guard:   netguard.New(netguard.Config{AllowLoopback: false}),
		BaseURL: "https://127.0.0.1:1",
	}
	ch := dn.Channel{ID: "ch-tg", Kind: dn.ChannelTelegram, Config: dn.TelegramConfig{ChatID: "-100123"}}
	sec, _ := json.Marshal(dn.TelegramSecret{BotToken: botToken})
	msg := dn.DeliveryMessage{Signal: dn.SignalRecord{Severity: dn.Critical, Topic: "disk.full"}, TitleRendered: "disk full"}

	_, err := sender.Send(context.Background(), ch, sec, msg)
	if err == nil {
		t.Fatal("expected SSRF/dial error")
	}
	if strings.Contains(err.Error(), botToken) || strings.Contains(err.Error(), "SUPER_SECRET_TELEGRAM_TOKEN") {
		t.Fatalf("Telegram error leaked BotToken: %q", err.Error())
	}
	c1, c2 := sender.httpClient(), sender.httpClient()
	if c1 != c2 {
		t.Fatal("expected Telegram Sender to reuse a single *http.Client")
	}
}
