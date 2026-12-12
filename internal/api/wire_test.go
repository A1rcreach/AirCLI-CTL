package api

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestFramesAndStrictDecode(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, Request{ID: "1", Op: OpIdentityWhoami}); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFrame(&buf); err != nil {
		t.Fatal(err)
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], MaxFrame+1)
	if _, err := ReadFrame(bytes.NewReader(hdr[:])); err == nil {
		t.Fatal("oversized frame accepted")
	}
	var p NameParams
	if err := DecodeStrict([]byte(`{"name":"x","confirm_root":true}`), &p); err == nil {
		t.Fatal("unknown field accepted (C1)")
	}
	if err := DecodeStrict([]byte(`{"name":"x"} {"name":"y"}`), &p); err == nil {
		t.Fatal("trailing data accepted")
	}
	if err := DecodeStrict([]byte(`{"name":"x"}`), &p); err != nil || p.Name != "x" {
		t.Fatal(err)
	}
}
