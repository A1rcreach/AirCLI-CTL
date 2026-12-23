package notify

import (
	"strings"
	"testing"
)

func TestValidate(t *testing.T) {
	ok := Draft{Topic: "service.drifted", Severity: Warn, Subject: "web", Title: T("notify.service.drifted.title", "service", "web"), Body: T("notify.service.drifted.body", "drift", "state: running → inactive"), Audience: Audience{Kind: Admins}}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := map[string]func(*Draft){
		"severity":   func(d *Draft) { d.Severity = "loud" },
		"title":      func(d *Draft) { d.Title = Text{} },
		"title key":  func(d *Draft) { d.Title = T("web drifted") },
		"long arg":   func(d *Draft) { d.Title = T("notify.x.title", "service", strings.Repeat("x", MaxArg+1)) },
		"arg name":   func(d *Draft) { d.Title = T("notify.x.title", "Service", "web") },
		"control":    func(d *Draft) { d.Title = T("notify.x.title", "service", "a\x1bb") },
		"body":       func(d *Draft) { d.Body = Text{Args: map[string]string{"a": "b"}} },
		"secret":     func(d *Draft) { d.Body = T("notify.x.body", "drift", "token=abcdef") },
		"audience":   func(d *Draft) { d.Audience = Audience{Kind: Account} },
		"admins+val": func(d *Draft) { d.Audience = Audience{Kind: Admins, Value: "x"} },
		"topic":      func(d *Draft) { d.Topic = "" },
	}
	for name, mut := range bad {
		d := ok
		mut(&d)
		if d.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestParseChannelConfigAllKindsAndValidation(t *testing.T) {
	cases := []struct {
		kind ChannelKind
		raw  string
	}{
		{ChannelWebhook, `{"url":"https://hooks.example.com/notify","locale":"en"}`},
		{ChannelSlack, `{"locale":"zh-CN"}`},
		{ChannelTelegram, `{"chat_id":"-100123456","locale":"en"}`},
		{ChannelSMTP, `{"host":"smtp.example.com","port":587,"from":"alerts@example.com","to":["ops@example.com"]}`},
	}
	for _, tc := range cases {
		cfg, err := ParseChannelConfig(tc.kind, tc.raw)
		if err != nil {
			t.Fatalf("ParseChannelConfig(%s) error: %v", tc.kind, err)
		}
		if cfg.Kind() != tc.kind {
			t.Fatalf("ParseChannelConfig(%s).Kind() = %s", tc.kind, cfg.Kind())
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate(%s) error: %v", tc.kind, err)
		}
	}

	// Unknown fields must be rejected.
	if _, err := ParseChannelConfig(ChannelSlack, `{"unknown":1}`); err == nil {
		t.Fatal("expected unknown field in slack config to be rejected")
	}

	// Webhook must reject plain http://.
	if err := (WebhookConfig{URL: "http://hooks.example.com/notify"}).Validate(); err == nil {
		t.Fatal("expected http:// webhook URL to be rejected")
	}

	// TelegramSecret must reject disallowed URL/path characters.
	for _, bad := range []string{"", "123:abc/evil", "123:abc?x=1", "123:abc#frag", "123:abc@host", "123:abc def"} {
		if err := (TelegramSecret{BotToken: bad}).Validate(); err == nil {
			t.Errorf("TelegramSecret(%q) expected validation error", bad)
		}
	}
	if err := (TelegramSecret{BotToken: "123456789:AAH_valid-Token_09"}).Validate(); err != nil {
		t.Fatalf("valid TelegramSecret rejected: %v", err)
	}
}
