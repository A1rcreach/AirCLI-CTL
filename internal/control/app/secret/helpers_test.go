package secret

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

func TestCheckValue(t *testing.T) {
	t.Parallel()
	if fault.KindOf(checkValue(nil)) != fault.Invalid {
		t.Fatal("empty")
	}
	if err := checkValue([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	big := bytes.Repeat([]byte("x"), api.SecretMaxValue+1)
	if fault.KindOf(checkValue(big)) != fault.Invalid {
		t.Fatal("too large")
	}
}

func TestBoundServicesDedupSorted(t *testing.T) {
	t.Parallel()
	got := boundServices([]port.SecretBinding{
		{Service: "b"}, {Service: "a"}, {Service: "b"},
	})
	if len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("%v", got)
	}
}

func TestSealAndRemoveSteps(t *testing.T) {
	t.Parallel()
	s := seal("db", 3, []byte("secret-value"))
	if s.Intent != api.IntentSecretSeal || s.Target != "db" {
		t.Fatalf("%+v", s)
	}
	var p api.SecretSeal
	if err := json.Unmarshal(s.Payload, &p); err != nil || p.Version != 3 || string(p.Value) != "secret-value" {
		t.Fatalf("%+v %v", p, err)
	}
	rm := remove("db", 2)
	if rm.Intent != api.IntentSecretRemove || rm.Target != "db" {
		t.Fatalf("%+v", rm)
	}
}

func TestPlural(t *testing.T) {
	t.Parallel()
	if plural(1, "file") != "1 file" || plural(2, "file") != "2 files" {
		t.Fatal(plural(1, "file"), plural(2, "file"))
	}
}
