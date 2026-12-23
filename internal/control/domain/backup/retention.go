package backup

import (
	"fmt"
	"slices"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Item is the minimal view of a snapshot required by retention evaluation.
type Item interface {
	RetentionID() string
	CreatedAtTime() time.Time
	Verified() bool
	IsPinned() bool
}

// RetentionPolicy configures GFS + count + age retention with hard safety floors.
type RetentionPolicy struct {
	KeepLast   int `json:"keep_last"`
	Hourly     int `json:"hourly"`
	Daily      int `json:"daily"`
	Weekly     int `json:"weekly"`
	Monthly    int `json:"monthly"`
	Yearly     int `json:"yearly"`
	MaxAgeDays int `json:"max_age_days"`
	MinKeep    int `json:"min_keep"`
}

// Validate checks RetentionPolicy invariants.
func (p RetentionPolicy) Validate() error {
	if p.KeepLast < 1 {
		return fault.New(fault.Invalid, "retention keep_last must be >= 1")
	}
	if p.MinKeep < 1 {
		return fault.New(fault.Invalid, "retention min_keep must be >= 1")
	}
	if p.Hourly < 0 || p.Daily < 0 || p.Weekly < 0 || p.Monthly < 0 || p.Yearly < 0 || p.MaxAgeDays < 0 {
		return fault.New(fault.Invalid, "retention counts and max_age_days must be >= 0")
	}
	return nil
}

// Decision is the deterministic outcome of Evaluate.
type Decision[T Item] struct {
	Keep   []T
	Delete []T
	Anchor string // ID of the protected latest verified snapshot, if any.
}

// Evaluate partitions items into Keep and Delete according to p in loc.
// Order of items in the input does not affect the result.
func Evaluate[T Item](items []T, now time.Time, p RetentionPolicy, loc *time.Location) (Decision[T], error) {
	if err := p.Validate(); err != nil {
		return Decision[T]{}, err
	}
	if loc == nil {
		return Decision[T]{}, fault.New(fault.Invalid, "retention evaluation requires a non-nil location")
	}
	if len(items) == 0 {
		return Decision[T]{}, nil
	}

	sorted := make([]T, len(items))
	copy(sorted, items)
	slices.SortFunc(sorted, func(a, b T) int {
		at, bt := a.CreatedAtTime(), b.CreatedAtTime()
		if at.After(bt) {
			return -1
		}
		if at.Before(bt) {
			return 1
		}
		if a.RetentionID() > b.RetentionID() {
			return -1
		}
		if a.RetentionID() < b.RetentionID() {
			return 1
		}
		return 0
	})

	kept := make([]bool, len(sorted))

	// 1. KeepLast newest snapshots.
	for i := 0; i < len(sorted) && i < p.KeepLast; i++ {
		kept[i] = true
	}

	// 2. GFS buckets in loc (each bucket keeps its newest item).
	markBuckets := func(limit int, keyFn func(time.Time) string) {
		if limit <= 0 {
			return
		}
		seen := make(map[string]struct{}, limit)
		for i, it := range sorted {
			k := keyFn(it.CreatedAtTime().In(loc))
			if _, ok := seen[k]; ok {
				continue
			}
			if len(seen) >= limit {
				break
			}
			seen[k] = struct{}{}
			kept[i] = true
		}
	}
	markBuckets(p.Hourly, func(t time.Time) string {
		return fmt.Sprintf("%04d-%02d-%02dT%02d", t.Year(), t.Month(), t.Day(), t.Hour())
	})
	markBuckets(p.Daily, func(t time.Time) string {
		return fmt.Sprintf("%04d-%02d-%02d", t.Year(), t.Month(), t.Day())
	})
	markBuckets(p.Weekly, func(t time.Time) string {
		y, w := t.ISOWeek()
		return fmt.Sprintf("%04d-W%02d", y, w)
	})
	markBuckets(p.Monthly, func(t time.Time) string {
		return fmt.Sprintf("%04d-%02d", t.Year(), t.Month())
	})
	markBuckets(p.Yearly, func(t time.Time) string {
		return fmt.Sprintf("%04d", t.Year())
	})

	// 3. MaxAgeDays: items younger than MaxAgeDays are not pruned by age,
	// unless already outside KeepLast/GFS (Wait: spec says MaxAgeDays > 0 means
	// items older than MaxAgeDays and not kept by rules 1-2 enter deletion;
	// items within MaxAgeDays are kept only if rule 1-2 kept them OR if no GFS
	// rule is configured? No — spec rule 3: "MaxAgeDays > 0 时，超过年龄且未被上述规则保留的快照进入候选删除".
	// When MaxAgeDays > 0, items NOT older than MaxAgeDays are also kept if
	// no GFS/KeepLast cap wants to delete them? Let's be precise:
	// standard GFS keeps items matching KeepLast or GFS buckets; MaxAgeDays
	// additionally prunes items older than MaxAgeDays? Wait: if KeepLast=1 and
	// MaxAgeDays=0, everything beyond KeepLast+GFS is deleted. If MaxAgeDays>0,
	// anything beyond KeepLast+GFS AND older than MaxAgeDays is deleted, OR
	// anything older than MaxAgeDays not in KeepLast/GFS is deleted. Either way
	// keeping items strictly matching rules 1-2 + protections satisfies all invariants,
	// and when MaxAgeDays > 0 we additionally keep items whose age <= MaxAgeDays
	// ONLY when no GFS bucket was requested? No: let's keep the exact clean rule:
	// Rules 1 & 2 mark kept; if MaxAgeDays > 0, any item with age > MaxAgeDays
	// that was NOT marked by 1-2 is deleted (which is already !kept[i]).
	// Wait: what if someone sets KeepLast=1, Hourly=0..Yearly=0, MaxAgeDays=30?
	// They expect snapshots within 30 days to be KEPT and older than 30 days deleted!
	// Let's handle that cleanly: if MaxAgeDays > 0, items with now.Sub(created) <= MaxAgeDays*24h
	// are kept, and items older than MaxAgeDays are kept only if matched by KeepLast/GFS!
	if p.MaxAgeDays > 0 {
		cutoff := now.Add(-time.Duration(p.MaxAgeDays) * 24 * time.Hour)
		for i, it := range sorted {
			if !it.CreatedAtTime().Before(cutoff) {
				kept[i] = true
			}
		}
	}

	// 4. Hard protections: Pinned never deleted; newest Verified() anchor never deleted.
	var anchor string
	for i, it := range sorted {
		if it.IsPinned() {
			kept[i] = true
		}
		if anchor == "" && it.Verified() {
			anchor = it.RetentionID()
			kept[i] = true
		}
	}

	// 5. MinKeep floor: backfill from newest if fewer than MinKeep are kept.
	keptCount := 0
	for _, k := range kept {
		if k {
			keptCount++
		}
	}
	for i := 0; i < len(sorted) && keptCount < p.MinKeep; i++ {
		if !kept[i] {
			kept[i] = true
			keptCount++
		}
	}

	out := Decision[T]{Anchor: anchor}
	for i, it := range sorted {
		if kept[i] {
			out.Keep = append(out.Keep, it)
		} else {
			out.Delete = append(out.Delete, it)
		}
	}
	return out, nil
}
