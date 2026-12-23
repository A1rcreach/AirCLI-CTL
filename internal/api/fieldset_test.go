package api_test

import (
	"encoding/json"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

func TestFieldSetJSONRoundTrip(t *testing.T) {
	cases := []struct {
		name string
		fs   api.FieldSet
		want string
	}{
		{"all", api.AllFields(), `{"all":true}`},
		{"some", api.SomeFields("title", "id"), `{"list":["id","title"]}`},
		{"none", api.NoFields(), `{"list":[]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := json.Marshal(tc.fs)
			if err != nil {
				t.Fatalf("Marshal: %v", err)
			}
			if string(b) != tc.want {
				t.Fatalf("Marshal = %s, want %s", b, tc.want)
			}
			var got api.FieldSet
			if err := json.Unmarshal(b, &got); err != nil {
				t.Fatalf("Unmarshal: %v", err)
			}
			if !got.Equal(tc.fs) {
				t.Fatalf("round-trip got %+v, want %+v", got, tc.fs)
			}
		})
	}
}

func TestFieldSetJSONRejects(t *testing.T) {
	rejects := []string{
		`["id","title"]`,
		`{}`,
		`{"all":true,"list":["id"]}`,
		`{"all":false}`,
		`{"list":null}`,
	}
	for _, raw := range rejects {
		var fs api.FieldSet
		if err := json.Unmarshal([]byte(raw), &fs); err == nil {
			t.Fatalf("expected error for %s, got %+v", raw, fs)
		}
	}
}
