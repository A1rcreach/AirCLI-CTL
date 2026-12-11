package unitfiles

import "testing"

func TestMessage(t *testing.T) {
	if m := message([]byte(`"hello"`)); m != "hello" {
		t.Fatal(m)
	}
	if m := message([]byte(`[104,105,0]`)); m != "hi\x00" {
		t.Fatalf("%q", m)
	}
	if m := message([]byte(`null`)); m != "" {
		t.Fatal(m)
	}
}
