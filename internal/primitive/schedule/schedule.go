// Package schedule parses five-field cron expressions and computes trigger
// instants in an explicit IANA time zone. It never reads the wall clock.
//
// Single source of truth (cross-repo semantic alignment):
//   - Backend:  AirCLI-CTL/internal/primitive/schedule (this package)
//   - Frontend: AirCLI-Web/src/primitive/schedule (preview-only mirror)
//
// Both implementations MUST preserve identical semantics across:
//   1. Supported macros: @hourly, @daily, @weekly, @monthly (only these four).
//   2. Standard 5-field cron (minute, hour, dom, month, dow; 0 and 7 = Sunday).
//   3. Vixie-cron DOM+DOW union (OR) semantics when both fields are restricted.
//   4. Calendar validity: leap day (Feb 29) advances to next leap year;
//      impossible dates (e.g. Feb 31) fail with ErrNoMatch.
//   5. IANA DST semantics: spring-forward non-existent local wall times are
//      skipped (never shifted); fall-back ambiguous local wall times fire once
//      on the first occurrence (earlier UTC offset / DST).
//   6. Any semantic change here MUST update TestSharedCrossRepoVectors and the
//      mirror vector table in AirCLI-Web/src/primitive/schedule.
package schedule

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

var (
	// ErrInvalidExpr reports a malformed cron expression.
	ErrInvalidExpr = errors.New("schedule: invalid cron expression")
	// ErrInvalidLocation reports a nil time.Location.
	ErrInvalidLocation = errors.New("schedule: location is required")
	// ErrNoMatch reports a valid expression with no calendar match (e.g. Feb 31).
	ErrNoMatch = errors.New("schedule: no matching instant within search horizon")
)

const maxSearchYears = 30

// Spec is a parsed five-field cron schedule.
type Spec struct {
	minute  uint64 // bits 0..59
	hour    uint32 // bits 0..23
	dom     uint32 // bits 1..31
	month   uint16 // bits 1..12
	dow     uint8  // bits 0..6 (0 = Sunday)
	domWild bool
	dowWild bool
}

var macros = map[string]string{
	"@hourly":  "0 * * * *",
	"@daily":   "0 0 * * *",
	"@weekly":  "0 0 * * 0",
	"@monthly": "0 0 1 * *",
}

var monthNames = map[string]int{
	"JAN": 1, "FEB": 2, "MAR": 3, "APR": 4, "MAY": 5, "JUN": 6,
	"JUL": 7, "AUG": 8, "SEP": 9, "OCT": 10, "NOV": 11, "DEC": 12,
}

var dowNames = map[string]int{
	"SUN": 0, "MON": 1, "TUE": 2, "WED": 3, "THU": 4, "FRI": 5, "SAT": 6,
}

// Parse parses a standard five-field cron expression or one of the four
// standard macros (@hourly, @daily, @weekly, @monthly).
func Parse(expr string) (Spec, error) {
	trimmed := strings.TrimSpace(expr)
	if trimmed == "" {
		return Spec{}, fmt.Errorf("%w: empty expression", ErrInvalidExpr)
	}
	if strings.HasPrefix(trimmed, "@") {
		expanded, ok := macros[strings.ToLower(trimmed)]
		if !ok {
			return Spec{}, fmt.Errorf("%w: unsupported macro %q", ErrInvalidExpr, trimmed)
		}
		trimmed = expanded
	}
	fields := strings.Fields(trimmed)
	if len(fields) != 5 {
		return Spec{}, fmt.Errorf("%w: expected 5 fields, got %d", ErrInvalidExpr, len(fields))
	}

	minMask, err := parseField(fields[0], 0, 59, nil, false)
	if err != nil {
		return Spec{}, fmt.Errorf("%w: minute: %v", ErrInvalidExpr, err)
	}
	hourMask, err := parseField(fields[1], 0, 23, nil, false)
	if err != nil {
		return Spec{}, fmt.Errorf("%w: hour: %v", ErrInvalidExpr, err)
	}
	domMask, err := parseField(fields[2], 1, 31, nil, false)
	if err != nil {
		return Spec{}, fmt.Errorf("%w: day-of-month: %v", ErrInvalidExpr, err)
	}
	monthMask, err := parseField(fields[3], 1, 12, monthNames, false)
	if err != nil {
		return Spec{}, fmt.Errorf("%w: month: %v", ErrInvalidExpr, err)
	}
	dowMask, err := parseField(fields[4], 0, 7, dowNames, true)
	if err != nil {
		return Spec{}, fmt.Errorf("%w: day-of-week: %v", ErrInvalidExpr, err)
	}

	return Spec{
		minute:  minMask,
		hour:    uint32(hourMask),
		dom:     uint32(domMask),
		month:   uint16(monthMask),
		dow:     uint8(dowMask),
		domWild: fields[2] == "*",
		dowWild: fields[4] == "*",
	}, nil
}

func parseField(field string, minVal, maxVal int, names map[string]int, foldSevenToZero bool) (uint64, error) {
	if field == "" {
		return 0, errors.New("empty field")
	}
	var mask uint64
	for part := range strings.SplitSeq(field, ",") {
		if part == "" {
			return 0, errors.New("empty list item")
		}
		step := 1
		base := part
		if slash := strings.IndexByte(part, '/'); slash >= 0 {
			if strings.IndexByte(part[slash+1:], '/') >= 0 {
				return 0, fmt.Errorf("multiple slashes in %q", part)
			}
			base = part[:slash]
			stepStr := part[slash+1:]
			if stepStr == "" {
				return 0, fmt.Errorf("missing step in %q", part)
			}
			n, err := parseNonNegInt(stepStr)
			if err != nil || n <= 0 {
				return 0, fmt.Errorf("invalid step %q", stepStr)
			}
			step = n
		}

		var lo, hi int
		switch {
		case base == "*":
			lo, hi = minVal, maxVal
			if foldSevenToZero {
				hi = 6
			}
		case strings.Contains(base, "-"):
			dash := strings.IndexByte(base, '-')
			if strings.IndexByte(base[dash+1:], '-') >= 0 {
				return 0, fmt.Errorf("multiple hyphens in %q", base)
			}
			var err error
			lo, err = parseAtom(base[:dash], minVal, maxVal, names)
			if err != nil {
				return 0, err
			}
			hi, err = parseAtom(base[dash+1:], minVal, maxVal, names)
			if err != nil {
				return 0, err
			}
			if lo > hi {
				return 0, fmt.Errorf("range start %d > end %d", lo, hi)
			}
		default:
			v, err := parseAtom(base, minVal, maxVal, names)
			if err != nil {
				return 0, err
			}
			lo = v
			if strings.Contains(part, "/") {
				hi = maxVal
				if foldSevenToZero && lo <= 6 {
					hi = 6
				}
			} else {
				hi = v
			}
		}

		for v := lo; v <= hi; v += step {
			bit := v
			if foldSevenToZero && bit == 7 {
				bit = 0
			}
			mask |= uint64(1) << uint(bit)
		}
	}
	if mask == 0 {
		return 0, errors.New("empty schedule field")
	}
	return mask, nil
}

func parseAtom(s string, minVal, maxVal int, names map[string]int) (int, error) {
	if s == "" {
		return 0, errors.New("empty value")
	}
	if names != nil {
		if v, ok := names[strings.ToUpper(s)]; ok {
			return v, nil
		}
	}
	v, err := parseNonNegInt(s)
	if err != nil {
		return 0, fmt.Errorf("invalid value %q", s)
	}
	if v < minVal || v > maxVal {
		return 0, fmt.Errorf("value %d out of range [%d, %d]", v, minVal, maxVal)
	}
	return v, nil
}

func parseNonNegInt(s string) (int, error) {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, errors.New("non-digit")
		}
	}
	return strconv.Atoi(s)
}

func (s Spec) matchMonth(m time.Month) bool {
	return s.month&(uint16(1)<<uint(m)) != 0
}

func (s Spec) matchDay(day int, wd time.Weekday) bool {
	domOK := s.dom&(uint32(1)<<uint(day)) != 0
	dowOK := s.dow&(uint8(1)<<uint(wd)) != 0
	if s.domWild && s.dowWild {
		return true
	}
	if s.domWild {
		return dowOK
	}
	if s.dowWild {
		return domOK
	}
	return domOK || dowOK
}

func (s Spec) matchHour(h int) bool {
	return s.hour&(uint32(1)<<uint(h)) != 0
}

func (s Spec) matchMinute(m int) bool {
	return s.minute&(uint64(1)<<uint(m)) != 0
}

func daysInMonth(year int, month time.Month) int {
	return time.Date(year, month+1, 0, 0, 0, 0, 0, time.UTC).Day()
}

// Next returns the earliest instant strictly after after that matches s in loc.
//
// DST handling:
//   - Spring-forward nonexistent local wall-clock times (e.g. 02:30 when clocks
//     jump 02:00 -> 03:00) are skipped rather than shifted to an unintended hour.
//   - Fall-back repeated local wall-clock hours match deterministically once
//     (at the first occurrence returned by time.Date).
func (s Spec) Next(after time.Time, loc *time.Location) (time.Time, error) {
	if loc == nil {
		return time.Time{}, ErrInvalidLocation
	}
	if s.minute == 0 || s.hour == 0 || s.dom == 0 || s.month == 0 || s.dow == 0 {
		return time.Time{}, fmt.Errorf("%w: uninitialized spec", ErrInvalidExpr)
	}

	localAfter := after.In(loc)
	startYear := localAfter.Year()
	maxYear := startYear + maxSearchYears

	y := startYear
	mo := localAfter.Month()
	d := localAfter.Day()
	h := localAfter.Hour()
	mi := localAfter.Minute()

	// Start searching from the wall-clock minute at or after localAfter.
	// When localAfter has sub-minute components or equals the candidate,
	// cand.After(after) filters it out without missing the same minute during
	// ambiguous DST transitions.
	for y <= maxYear {
		if !s.matchMonth(mo) {
			mo++
			if mo > time.December {
				mo = time.January
				y++
			}
			d, h, mi = 1, 0, 0
			continue
		}

		dim := daysInMonth(y, mo)
		if d > dim {
			mo++
			if mo > time.December {
				mo = time.January
				y++
			}
			d, h, mi = 1, 0, 0
			continue
		}

		wd := time.Date(y, mo, d, 0, 0, 0, 0, time.UTC).Weekday()
		if !s.matchDay(d, wd) {
			d++
			h, mi = 0, 0
			continue
		}

		for ; h < 24; h++ {
			if !s.matchHour(h) {
				mi = 0
				continue
			}
			for ; mi < 60; mi++ {
				if !s.matchMinute(mi) {
					continue
				}
				cand := time.Date(y, mo, d, h, mi, 0, 0, loc)
				// Reject spring-forward nonexistent wall-clock times where Go
				// normalizes the local hour/minute to a different wall time.
				if cand.Year() != y || cand.Month() != mo || cand.Day() != d || cand.Hour() != h || cand.Minute() != mi {
					continue
				}
				if cand.After(after) {
					return cand, nil
				}
			}
			mi = 0
		}
		d++
		h, mi = 0, 0
	}

	return time.Time{}, ErrNoMatch
}

// Missed returns up to limit scheduled instants t satisfying last < t <= now
// in loc, in strictly ascending order.
func (s Spec) Missed(last, now time.Time, loc *time.Location, limit int) ([]time.Time, error) {
	if loc == nil {
		return nil, ErrInvalidLocation
	}
	if limit < 0 {
		return nil, errors.New("schedule: limit must be non-negative")
	}
	if limit == 0 || !now.After(last) {
		return nil, nil
	}
	out := make([]time.Time, 0, min(limit, 16))
	cur := last
	for len(out) < limit {
		next, err := s.Next(cur, loc)
		if err != nil {
			return nil, err
		}
		if next.After(now) {
			break
		}
		out = append(out, next)
		cur = next
	}
	return out, nil
}
