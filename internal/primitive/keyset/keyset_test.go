package keyset

import (
	"errors"
	"math"
	"strings"
	"testing"
)

func TestFormatAndParseRoundTrip(t *testing.T) {
	cases := []Cursor{
		{TS: 0, ID: "a"},
		{TS: 1700000000, ID: "dlv-0194f1"},
		{TS: math.MaxInt64, ID: strings.Repeat("x", DefaultMaxIDLen)},
		{TS: 42, ID: "ns:sub:1"},
	}
	for _, tc := range cases {
		raw := Format(tc.TS, tc.ID)
		if got := tc.String(); got != raw {
			t.Fatalf("String()=%q want %q", got, raw)
		}
		parsed, err := Parse(raw, 0)
		if err != nil {
			t.Fatalf("Parse(%q) unexpected err: %v", raw, err)
		}
		if parsed != tc {
			t.Fatalf("Parse(%q)=%+v want %+v", raw, parsed, tc)
		}
	}
}

func TestParseRejectsInvalid(t *testing.T) {
	bad := []struct {
		name   string
		raw    string
		maxLen int
	}{
		{"empty", "", 0},
		{"no_sep", "12345", 0},
		{"empty_ts", ":abc", 0},
		{"empty_id", "123:", 0},
		{"negative_ts", "-1:abc", 0},
		{"plus_ts", "+1:abc", 0},
		{"space_ts", " 1:abc", 0},
		{"alpha_ts", "12a:abc", 0},
		{"overflow_ts", "9223372036854775808:abc", 0},
		{"id_too_long_default", "1:" + strings.Repeat("a", DefaultMaxIDLen+1), 0},
		{"id_too_long_custom", "1:abcd", 3},
		{"nul_in_id", "1:ab\x00cd", 0},
		{"newline_in_id", "1:ab\ncd", 0},
		{"del_in_id", "1:ab\x7fcd", 0},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if c, err := Parse(tc.raw, tc.maxLen); !errors.Is(err, ErrInvalidCursor) {
				t.Fatalf("Parse(%q, %d)=(%+v, %v), want ErrInvalidCursor", tc.raw, tc.maxLen, c, err)
			}
		})
	}
}
