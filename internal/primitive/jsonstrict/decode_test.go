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
