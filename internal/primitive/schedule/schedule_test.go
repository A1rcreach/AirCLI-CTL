package schedule

import (
	"errors"
	"testing"
	"time"
)

func mustLoc(t *testing.T, name string) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation(name)
	if err != nil {
		t.Fatalf("LoadLocation(%q): %v", name, err)
	}
	return loc
}

func TestParseAndBasicNext(t *testing.T) {
	utc := time.UTC
	cases := []struct {
		expr  string
		after time.Time
		want  time.Time
	}{
		{
			expr:  "0 3 * * *",
			after: time.Date(2026, 1, 10, 3, 0, 0, 0, utc),
			want:  time.Date(2026, 1, 11, 3, 0, 0, 0, utc),
		},
		{
			expr:  "*/15 9-17 * * MON-FRI",
			after: time.Date(2026, 1, 9, 17, 45, 0, 0, utc), // Friday
			want:  time.Date(2026, 1, 12, 9, 0, 0, 0, utc),  // Monday
		},
		{
			expr:  "@hourly",
			after: time.Date(2026, 5, 1, 10, 0, 1, 0, utc),
			want:  time.Date(2026, 5, 1, 11, 0, 0, 0, utc),
		},
		{
			expr:  "@daily",
			after: time.Date(2026, 5, 1, 0, 0, 0, 0, utc),
			want:  time.Date(2026, 5, 2, 0, 0, 0, 0, utc),
		},
		{
			expr:  "@weekly",
			after: time.Date(2026, 5, 3, 0, 0, 0, 0, utc), // Sunday
			want:  time.Date(2026, 5, 10, 0, 0, 0, 0, utc),
		},
		{
			expr:  "@monthly",
			after: time.Date(2026, 1, 31, 23, 59, 0, 0, utc),
			want:  time.Date(2026, 2, 1, 0, 0, 0, 0, utc),
		},
		{
			// Leap day Feb 29.
			expr:  "0 0 29 FEB *",
			after: time.Date(2026, 1, 1, 0, 0, 0, 0, utc),
			want:  time.Date(2028, 2, 29, 0, 0, 0, 0, utc),
		},
		{
			// Month-end 31st skips February and April.
			expr:  "30 23 31 * *",
			after: time.Date(2026, 1, 31, 23, 30, 0, 0, utc),
			want:  time.Date(2026, 3, 31, 23, 30, 0, 0, utc),
		},
		{
			// Both DOM and DOW restricted -> OR semantics (15th OR Sunday).
			// 2026-01-11 is Sunday, 2026-01-15 is Thursday.
			expr:  "0 12 15 * 7",
			after: time.Date(2026, 1, 10, 0, 0, 0, 0, utc),
			want:  time.Date(2026, 1, 11, 12, 0, 0, 0, utc),
		},
		{
			expr:  "0 12 15 * 7",
			after: time.Date(2026, 1, 11, 12, 0, 0, 0, utc),
			want:  time.Date(2026, 1, 15, 12, 0, 0, 0, utc),
		},
	}

	for _, tc := range cases {
		spec, err := Parse(tc.expr)
		if err != nil {
			t.Fatalf("Parse(%q) failed: %v", tc.expr, err)
		}
		got, err := spec.Next(tc.after, utc)
		if err != nil {
			t.Fatalf("Next(%q, %v) failed: %v", tc.expr, tc.after, err)
		}
		if !got.Equal(tc.want) {
			t.Fatalf("Next(%q, %v) = %v, want %v", tc.expr, tc.after, got, tc.want)
		}
	}
}

func TestDSTAmericaNewYork(t *testing.T) {
	ny := mustLoc(t, "America/New_York")

	// Spring forward: 2026-03-08 02:00 jumps to 03:00 EDT.
	// 02:30 does not exist on 2026-03-08, so it must be skipped to 2026-03-09 02:30 EDT.
	specSpring, err := Parse("30 2 * * *")
	if err != nil {
		t.Fatal(err)
	}
	afterSpring := time.Date(2026, 3, 8, 1, 0, 0, 0, ny)
	gotSpring, err := specSpring.Next(afterSpring, ny)
	if err != nil {
		t.Fatal(err)
	}
	wantSpring := time.Date(2026, 3, 9, 2, 30, 0, 0, ny)
	if !gotSpring.Equal(wantSpring) {
		t.Fatalf("spring forward: got %v, want %v", gotSpring, wantSpring)
	}

	// Fall back: 2026-11-01 01:00..01:59 occurs twice (EDT then EST).
	// 01:30 must fire deterministically once (at 01:30 EDT) and next on Nov 2.
	specFall, err := Parse("30 1 * * *")
	if err != nil {
		t.Fatal(err)
	}
	afterFall := time.Date(2026, 11, 1, 0, 0, 0, 0, ny)
	first, err := specFall.Next(afterFall, ny)
	if err != nil {
		t.Fatal(err)
	}
	wantFirst := time.Date(2026, 11, 1, 1, 30, 0, 0, ny)
	if !first.Equal(wantFirst) {
		t.Fatalf("fall back first: got %v, want %v", first, wantFirst)
	}
	second, err := specFall.Next(first, ny)
	if err != nil {
		t.Fatal(err)
	}
	wantSecond := time.Date(2026, 11, 2, 1, 30, 0, 0, ny)
	if !second.Equal(wantSecond) {
		t.Fatalf("fall back second: got %v, want %v", second, wantSecond)
	}
}

func TestMissedBounded(t *testing.T) {
	spec, err := Parse("0 * * * *")
	if err != nil {
		t.Fatal(err)
	}
	last := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	now := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)

	got, err := spec.Missed(last, now, time.UTC, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("len = %d, want 3", len(got))
	}
	if !got[0].Equal(time.Date(2026, 6, 1, 1, 0, 0, 0, time.UTC)) ||
		!got[2].Equal(time.Date(2026, 6, 1, 3, 0, 0, 0, time.UTC)) {
		t.Fatalf("unexpected missed instants: %v", got)
	}

	// Clock rollback (now <= last) returns empty slice.
	empty, err := spec.Missed(now, last, time.UTC, 5)
	if err != nil || len(empty) != 0 {
		t.Fatalf("rollback: got %v, %v", empty, err)
	}
}

func TestParseRejectsInvalid(t *testing.T) {
	bad := []string{
		"",
		"   ",
		"* * * *",
		"* * * * * *",
		"@reboot",
		"@yearly",
		"60 * * * *",
		"* 24 * * *",
		"* * 0 * *",
		"* * 32 * *",
		"* * * 0 *",
		"* * * 13 *",
		"* * * * 8",
		"*/0 * * * *",
		"5-2 * * * *",
		"1,,2 * * * *",
		"1/2/3 * * * *",
		"abc * * * *",
	}
	for _, expr := range bad {
		if _, err := Parse(expr); !errors.Is(err, ErrInvalidExpr) {
			t.Fatalf("Parse(%q) = %v, want ErrInvalidExpr", expr, err)
		}
	}

	// Impossible calendar date (Feb 31) returns ErrNoMatch.
	feb31, err := Parse("0 0 31 2 *")
	if err != nil {
		t.Fatalf("Parse(feb31): %v", err)
	}
	if _, err := feb31.Next(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), time.UTC); !errors.Is(err, ErrNoMatch) {
		t.Fatalf("feb31 Next = %v, want ErrNoMatch", err)
	}

	// Nil location is rejected.
	spec, _ := Parse("@daily")
	if _, err := spec.Next(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), nil); !errors.Is(err, ErrInvalidLocation) {
		t.Fatalf("nil loc Next = %v, want ErrInvalidLocation", err)
	}
}
