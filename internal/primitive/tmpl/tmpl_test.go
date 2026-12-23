package tmpl

import (
	"encoding/json"
	"testing"
)

func TestParseAndRenderEscapers(t *testing.T) {
	allow := map[string]bool{"title": true, "body": true, "severity": true}
	tp, err := Parse("{\"title\":\"{{ .title }}\",\"body\":\"{{ .body }}\",\"sev\":\"{{ .severity }}\"}", allow)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	data := map[string]string{
		"title":    "CPU \"hot\" & <high>\nline2",
		"body":     "line1\nline2",
		"severity": "critical",
	}

	gotJSON := tp.Render(data, JSON)
	var decoded map[string]string
	if err := json.Unmarshal([]byte(gotJSON), &decoded); err != nil {
		t.Fatalf("JSON escaper produced invalid JSON %q: %v", gotJSON, err)
	}
	if decoded["title"] != data["title"] || decoded["body"] != data["body"] {
		t.Fatalf("decoded mismatch: %#v", decoded)
	}

	slackTp, _ := Parse("[{{ .severity }}] {{ .title }}", allow)
	if got := slackTp.Render(map[string]string{"severity": "critical", "title": "<a>&b"}, SlackMrkdwn); got != "[critical] &lt;a&gt;&amp;b" {
		t.Fatalf("SlackMrkdwn = %q", got)
	}
	if got := slackTp.Render(map[string]string{"severity": "critical", "title": "<b>\"x\"</b>"}, TelegramHTML); got != "[critical] &lt;b&gt;&#34;x&#34;&lt;/b&gt;" {
		t.Fatalf("TelegramHTML = %q", got)
	}
	if got := slackTp.Render(map[string]string{"severity": "info"}, PlainText); got != "[info] " {
		t.Fatalf("PlainText missing field = %q", got)
	}
}

func TestParseRejectsInjectionAndUnknownFields(t *testing.T) {
	allow := map[string]bool{"title": true}
	bad := []string{
		"{{ .secret }}",
		"{{ range .items }}{{ end }}",
		"{{ printf \"%s\" .title }}",
		"{{ .title",
		"stray }}",
		"{{ {{ .title }} }}",
	}
	for _, src := range bad {
		if _, err := Parse(src, allow); err == nil {
			t.Errorf("Parse(%q) expected error", src)
		}
	}
	if err := RejectCRLF("Subject: ok\r\nBcc: evil@example.com"); err == nil {
		t.Fatalf("expected RejectCRLF error")
	}
	if err := RejectCRLF("Subject: ok\x00injected"); err == nil {
		t.Fatalf("expected RejectCRLF error for NUL byte")
	}
	if err := RejectCRLF("Subject: ok"); err != nil {
		t.Fatalf("unexpected RejectCRLF error: %v", err)
	}
}
