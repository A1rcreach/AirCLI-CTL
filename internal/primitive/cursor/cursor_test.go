package cursor

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestEncodeDecodeRoundTrip(t *testing.T) {
	cases := []Token{
		{AtNano: 0, Seq: 1},
		{AtNano: 1796112000_123456789, Seq: 1},
		{AtNano: 1796112000_123456789, Seq: 42, Key: "pod-a/app#3"},
	}
	for _, tc := range cases {
		enc, err := Encode(tc)
		if err != nil {
			t.Fatalf("Encode(%+v): %v", tc, err)
		}
		if !strings.HasPrefix(enc, "cur_") {
			t.Fatalf("encoded cursor %q missing cur_ prefix", enc)
		}
		got, err := Decode(enc)
		if err != nil {
			t.Fatalf("Decode(%q): %v", enc, err)
		}
		if got != tc {
			t.Fatalf("round-trip mismatch: got %+v, want %+v", got, tc)
		}
	}
}

func TestEncodeValidation(t *testing.T) {
	bad := []Token{
		{AtNano: -1, Seq: 1},
		{AtNano: 100, Seq: 0},
		{AtNano: 100, Seq: 1, Key: "has:colon"},
		{AtNano: 100, Seq: 1, Key: "ctrl\nchar"},
		{AtNano: 100, Seq: 1, Key: strings.Repeat("a", MaxKeyLen+1)},
	}
	for _, tc := range bad {
		if _, err := Encode(tc); !errors.Is(err, ErrInvalidCursor) {
			t.Fatalf("Encode(%+v) = %v, want ErrInvalidCursor", tc, err)
		}
	}
}

func TestDecodeRejectsMalformedAndLegacy(t *testing.T) {
	makeRaw := func(s string) string {
		return "cur_" + base64.RawURLEncoding.EncodeToString([]byte(s))
	}
	bad := []string{
		"",
		"2026-12-25T00:00:00.123456789Z", // legacy RFC3339Nano MUST be rejected
		"cur_",
		"bad_" + base64.RawURLEncoding.EncodeToString([]byte("1:100:1:")),
		"c1_!!!notbase64!!!",
		makeRaw("2:100:1:"),
		makeRaw("1:100:0:"),
		makeRaw("1:-1:1:"),
		makeRaw("1:0100:1:"),
		makeRaw("1:100:01:"),
		makeRaw("1:100:1"),
		makeRaw("1:100:1:a:b"),
		makeRaw("1:100:1:bad\x00key"),
		"cur_" + strings.Repeat("A", MaxEncodedLen),
	}
	for _, raw := range bad {
		if _, err := Decode(raw); !errors.Is(err, ErrInvalidCursor) {
			t.Fatalf("Decode(%q) = %v, want ErrInvalidCursor", raw, err)
		}
	}
}

func TestAfterSameNanosecond(t *testing.T) {
	tok := Token{AtNano: 1000, Seq: 2}
	if tok.After(999, 1) || tok.After(1000, 1) || tok.After(1000, 2) {
		t.Fatal("expected earlier or already-seen items to be excluded")
	}
	if !tok.After(1000, 3) || !tok.After(1001, 1) {
		t.Fatal("expected later same-nanosecond ordinal and later timestamp to be included")
	}
}
