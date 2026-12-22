package cli

import (
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/apiclient"
	"github.com/A1rcreach/AirCLI-CTL/internal/i18n"
)

// Every command's help and every API error code has a text in every
// locale (the catalogs themselves are checked for equal key sets in
// internal/i18n).
func TestCatalogCoversCLI(t *testing.T) {
	root := NewRoot(io.Discard, strings.NewReader(""), "en")
	for _, l := range i18n.Locales() {
		cat := i18n.For(l)
		var walk func(c *cobra.Command)
		walk = func(c *cobra.Command) {
			if c.Name() != "help" && c.Name() != "completion" && !c.Hidden && !cat.Has(commandKey(c)) {
				t.Errorf("%s: no %s", l, commandKey(c))
			}
			for _, s := range c.Commands() {
				walk(s)
			}
		}
		walk(root)
		for _, c := range api.Codes {
			if !cat.Has(c.MessageKey()) {
				t.Errorf("%s: no message for %s (%s)", l, c, c.MessageKey())
			}
			if k := api.DetailKey(c); !cat.Has(k) {
				t.Errorf("%s: no %s for %s", l, k, c)
			}
		}
	}
}

func TestLanguageAndErrorText(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if l := Language([]string{"status", "--lang", "zh-CN"}, env(nil)); l != "zh-CN" {
		t.Errorf("flag: %s", l)
	}
	if l := Language(nil, env(map[string]string{"LANG": "zh_CN.UTF-8"})); l != "zh-CN" {
		t.Errorf("LANG: %s", l)
	}
	if l := Language([]string{"--lang=en"}, env(map[string]string{"LANG": "zh_CN.UTF-8"})); l != "en" {
		t.Errorf("flag over env: %s", l)
	}
	err := api.ErrorText(api.CodeNotFound, api.Detail("err.detail.not_found"), "service web")
	if got := ErrorText(err, "zh-CN"); got != "未找到（AIR-NOT-FOUND）：没有找到请求的对象" {
		t.Errorf("zh: %q", got)
	}
	if got := ErrorText(err, "en"); got != "not found (AIR-NOT-FOUND): The requested item was not found" {
		t.Errorf("en: %q", got)
	}
	root := NewRoot(io.Discard, strings.NewReader(""), "zh-CN")
	Localize(root, "zh-CN")
	if s, _, _ := root.Find([]string{"service", "list"}); s.Short != "列出受管与登记的服务" {
		t.Errorf("localized help: %q", s.Short)
	}
}

func TestLanguagePrecedenceAndExitCodes(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

	if l := Language(nil, env(map[string]string{"AIRCTL_LANG": "zh-CN", "LANG": "en_US.UTF-8"})); l != "zh-CN" {
		t.Errorf("AIRCTL_LANG precedence: got %q, want zh-CN", l)
	}
	if l := Language(nil, env(map[string]string{
		"LC_ALL":      "zh_CN.UTF-8",
		"LC_MESSAGES": "en_US.UTF-8",
		"LANG":        "en_US.UTF-8",
	})); l != "zh-CN" {
		t.Errorf("LC_ALL precedence: got %q, want zh-CN", l)
	}
	if l := Language(nil, env(map[string]string{
		"LC_MESSAGES": "zh_CN.UTF-8",
		"LANG":        "en_US.UTF-8",
	})); l != "zh-CN" {
		t.Errorf("LC_MESSAGES precedence: got %q, want zh-CN", l)
	}
	if l := Language(nil, env(nil)); l != "en" {
		t.Errorf("fallback locale: got %q, want en", l)
	}

	if got := ErrorText(errors.New("plain failure"), "zh-CN"); got != "plain failure" {
		t.Errorf("plain ErrorText: %q", got)
	}

	if got := ExitCode(nil); got != 0 {
		t.Errorf("nil ExitCode: %d", got)
	}
	if got := ExitCode(&apiclient.UnavailableError{}); got != ExitUnavailable {
		t.Errorf("UnavailableError ExitCode: %d", got)
	}
	if got := ExitCode(api.ErrorText(api.CodeDenied, api.Detail("err.detail.denied"), "no")); got != 3 {
		t.Errorf("CodeDenied ExitCode: %d", got)
	}
	if got := ExitCode(usagef("bad flag")); got != 2 {
		t.Errorf("usagef ExitCode: %d", got)
	}
	if got := ExitCode(errors.New(`unknown command "nope" for "airctl"`)); got != 2 {
		t.Errorf("unknown command ExitCode: %d", got)
	}
	if got := ExitCode(errors.New("boom")); got != 1 {
		t.Errorf("generic error ExitCode: %d", got)
	}
}
