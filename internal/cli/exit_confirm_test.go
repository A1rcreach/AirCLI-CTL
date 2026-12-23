package cli

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/apiclient"
	"github.com/A1rcreach/AirCLI-CTL/internal/i18n"
)

func TestExitCodeTable(t *testing.T) {
	t.Parallel()
	cases := []struct {
		err  error
		want int
	}{
		{nil, 0},
		{&apiclient.UnavailableError{}, ExitUnavailable},
		{api.ErrorText(api.CodeInvalid, api.Detail("err.detail.x"), "bad"), 2},
		{api.ErrorText(api.CodeDenied, api.Detail("err.detail.x"), "no"), 3},
		{api.ErrorText(api.CodeSafetyCheck, api.Detail("err.detail.x"), "safe"), 3},
		{api.ErrorText(api.CodeNotFound, api.Detail("err.detail.x"), "missing"), 4},
		{api.ErrorText(api.CodeConflict, api.Detail("err.detail.x"), "busy"), 5},
		{api.ErrorText(api.CodeContract, api.Detail("err.detail.x"), "contract"), 5},
		{api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.x"), "down"), 6},
		{api.ErrorText(api.CodeInternal, api.Detail("err.detail.x"), "oops"), 1},
		{usagef("bad arg"), 2},
		{usagek("cli.confirm.refused", nil), 2},
		{errors.New(`unknown command "nope" for "airctl"`), 2},
		{errors.New("accepts 1 arg(s), received 0"), 2},
		{errors.New("unknown flag: --nope"), 2},
		{errors.New("boom"), 1},
	}
	for _, c := range cases {
		if got := ExitCode(c.err); got != c.want {
			t.Errorf("%v: ExitCode=%d want %d", c.err, got, c.want)
		}
	}
}

func TestConfirmRefusedAndYesSkips(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	e := &env{out: &out, in: strings.NewReader("n\n"), cat: i18n.For("en")}
	if err := e.confirm("cli.confirm.service.uninstall", map[string]string{"name": "web"}); err == nil {
		t.Fatal("expected refused")
	} else if ExitCode(err) != 2 {
		t.Fatalf("exit %d for %v", ExitCode(err), err)
	}
	if !strings.Contains(out.String(), i18n.For("en").T("cli.confirm.suffix", nil)) {
		t.Fatalf("prompt missing: %q", out.String())
	}

	out.Reset()
	e = &env{out: &out, in: strings.NewReader(""), cat: i18n.For("en"), yes: true}
	if err := e.confirm("cli.confirm.service.uninstall", map[string]string{"name": "web"}); err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 {
		t.Fatalf("prompt with --yes: %q", out.String())
	}
}

func TestAskYesNo(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	e := &env{out: &out, in: strings.NewReader("yes\n"), cat: i18n.For("en")}
	if !e.ask("restart?") {
		t.Fatal("yes")
	}
	e = &env{out: &out, in: strings.NewReader("no\n"), cat: i18n.For("en")}
	if e.ask("restart?") {
		t.Fatal("no")
	}
}

func TestPrintJSONIndent(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	e := &env{out: &out, cat: i18n.For("en")}
	if err := e.printJSON([]byte(`{"ok":true,"n":1}`)); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.Contains(got, "\"ok\": true") || !strings.Contains(got, "\"n\": 1") {
		t.Fatalf("%q", got)
	}
}

func TestErrorTextAPIAndUsage(t *testing.T) {
	t.Parallel()
	got := ErrorText(api.ErrorText(api.CodeDenied, api.Detail("err.detail.denied"), "no"), "en")
	if !strings.Contains(got, string(api.CodeDenied)) {
		t.Fatalf("%q", got)
	}
	got = ErrorText(usagek("cli.confirm.refused", nil), "en")
	if got != i18n.For("en").T("cli.confirm.refused", nil) {
		t.Fatalf("%q", got)
	}
}
