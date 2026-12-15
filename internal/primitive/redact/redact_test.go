package redact

import "testing"

func TestLine(t *testing.T) {
	for in, want := range map[string]string{
		"connecting with token=abcdef1234 to x": "connecting with token=*** to x",
		"run --password hunter2 now":            "run --password *** now",
		"\x1b[31mred\x1b[0m\tok\r\x07":          "red\tok",
		"\x1b]0;title\x07after\x00\x7f\u0085":   "after",
		"bad \xff byte":                         "bad  byte",
		"plain text":                            "plain text",
	} {
		if got := Line(in); got != want {
			t.Errorf("Line(%q) = %q, want %q", in, got, want)
		}
	}
	if !Carries("--password hunter2") || Carries("plain text") {
		t.Fatal("Carries")
	}
}
