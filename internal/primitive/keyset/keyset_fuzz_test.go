package keyset

import "testing"

func FuzzNotifyCursorDecode(f *testing.F) {
	f.Add("")
	f.Add(Format(1766534400, "del-001"))
	f.Add("1766534400:abc")
	f.Add("not-a-cursor")
	f.Add("0:")
	f.Add("-1:id")
	f.Add("99999999999999999999999999:id")

	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 4096 {
			return
		}
		cur, err := Parse(raw, DefaultMaxIDLen)
		if err == nil && raw != "" {
			// Round-trip invariant: every parsed non-empty cursor must re-format and re-parse cleanly.
			again, err2 := Parse(Format(cur.TS, cur.ID), DefaultMaxIDLen)
			if err2 != nil || again != cur {
				t.Fatalf("cursor round-trip mismatch: %+v -> %+v (err=%v)", cur, again, err2)
			}
		}
	})
}
