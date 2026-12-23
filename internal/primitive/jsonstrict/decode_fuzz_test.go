package jsonstrict

import "testing"

func FuzzDecode(f *testing.F) {
	for _, seed := range []string{
		`{"name":"a"}`,
		`["a"]`,
		`3`,
		``,
		`{"name":"a","extra":1}`,
		`{"name":"a"}{"name":"b"}`,
		`{]`,
		`null`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		var obj map[string]any
		_ = Decode([]byte(raw), &obj)
		var arr []any
		_ = Decode([]byte(raw), &arr)
		var n any
		_ = Decode([]byte(raw), &n)
	})
}
