package setting

import (
	"strings"
	"testing"

	ds "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"
)

// Load refuses a declaration the registry rejects (the control service then
// does not start): a key twice, an item without its texts, an invalid
// default. The real declarations load.
func TestLoadRejects(t *testing.T) {
	ui := (&Module{}).Settings()
	if err := (&Module{}).Load([]ds.Set{ui}); err != nil {
		t.Fatalf("the ui items: %v", err)
	}
	dup := ds.Set{Owner: "other", Items: []ds.Desc{{Key: "other.x", Scope: ds.Account, Kind: ds.Bool, Default: "true", Category: ds.Layout}}}
	cases := map[string][]ds.Set{
		"declared twice": {ui, {Owner: "ui"}},
		"no text":        {ui, dup},
		"not canonical":  {{Owner: "ui", Items: []ds.Desc{{Key: "ui.theme", Scope: ds.Account, Kind: ds.Enum, Values: []string{"dark"}, Default: "dark", Category: ds.Appearance}}}},
	}
	for name, sets := range cases {
		err := (&Module{}).Load(sets)
		if err == nil {
			t.Errorf("%s: loaded", name)
			continue
		}
		if name == "no text" && !strings.Contains(err.Error(), "setting.other.x.title") {
			t.Errorf("no text: %v", err)
		}
	}
}
