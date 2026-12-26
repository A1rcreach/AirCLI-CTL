package jsonstrict

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestDecode(t *testing.T) {
	var obj struct {
		Name string `json:"name"`
	}
	if err := Decode([]byte(`{"name":"a"}`), &obj); err != nil || obj.Name != "a" {
		t.Fatalf("object: %+v %v", obj, err)
	}
	var arr []string
	if err := Decode([]byte(`["a"]`), &arr); err != nil || len(arr) != 1 || arr[0] != "a" {
		t.Fatalf("array: %v %v", arr, err)
	}
	var n int
	if err := Decode([]byte(`3`), &n); err != nil || n != 3 {
		t.Fatalf("scalar: %d %v", n, err)
	}
	if err := Decode([]byte(``), &obj); err == nil || !Is(err) {
		t.Fatalf("empty: %v", err)
	}
	if err := Decode([]byte(`{"name":"a","extra":1}`), &obj); err == nil || !Is(err) {
		t.Fatalf("unknown field: %v", err)
	}
	if err := Decode([]byte(`{"name":"a"}{"name":"b"}`), &obj); err == nil || !Is(err) {
		t.Fatalf("trailing: %v", err)
	}
	err := Decode([]byte(`{]`), &obj)
	if err == nil || !Is(err) {
		t.Fatalf("malformed: %v", err)
	}
	var syn *json.SyntaxError
	if !errors.As(err, &syn) {
		t.Fatalf("malformed should unwrap to SyntaxError: %v", err)
	}
}

func TestRecursiveDuplicateKeys(t *testing.T) {
	type inner struct {
		A int `json:"a"`
	}
	type outer struct {
		Sub  inner   `json:"sub"`
		List []inner `json:"list"`
	}

	cases := []struct {
		name string
		raw  string
	}{
		{"top-level dup", `{"sub":{"a":1},"sub":{"a":2}}`},
		{"nested object dup", `{"sub":{"a":1,"a":2}}`},
		{"array element object dup", `{"list":[{"a":1},{"a":2,"a":3}]}`},
		{"unicode escaped top-level dup", `{"sub":{"a":1},"\u0073ub":{"a":2}}`},
		{"unicode escaped nested dup", `{"sub":{"a":1,"\u0061":2}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out outer
			err := Decode([]byte(tc.raw), &out)
			if err == nil || !Is(err) {
				t.Fatalf("Decode(%s) expected jsonstrict error, got %v", tc.raw, err)
			}
			if _, err := ObjectKeys([]byte(tc.raw)); err == nil || !Is(err) {
				t.Fatalf("ObjectKeys(%s) expected jsonstrict error, got %v", tc.raw, err)
			}
		})
	}

	// Valid nested object succeeds and returns top-level keys.
	valid := `{"sub":{"a":1},"list":[{"a":2}]}`
	keys, err := ObjectKeys([]byte(valid))
	if err != nil {
		t.Fatalf("valid ObjectKeys failed: %v", err)
	}
	if !keys["sub"] || !keys["list"] || len(keys) != 2 {
		t.Fatalf("unexpected keys: %+v", keys)
	}
}
