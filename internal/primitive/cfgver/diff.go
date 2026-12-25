package cfgver

import (
	"fmt"
	"strings"
)

// DiffLine is one line in a diff hunk.
type DiffLine struct {
	Kind string // "context", "add", or "del"
	Text string
}

// Hunk is one contiguous diff block with surrounding context.
type Hunk struct {
	OldStart int
	OldCount int
	NewStart int
	NewCount int
	Lines    []DiffLine
}

// DiffResult is the structured and unified diff between two sanitized texts.
type DiffResult struct {
	Changed   bool
	Added     int
	Removed   int
	Truncated bool
	Unified   string
	Hunks     []Hunk
}

type rawOp struct {
	kind string // "context", "add", "del"
	text string
	oldN int // 1-based line number in old (0 for add)
	newN int // 1-based line number in new (0 for del)
}

// Diff computes a deterministic unified diff and structured hunks between
// before and after with 3 lines of context. Inputs exceeding MaxDiffLines are
// bounded so memory and CPU stay predictable.
func Diff(before, after, oldLabel, newLabel string) DiffResult {
	if before == after {
		return DiffResult{Hunks: []Hunk{}}
	}
	a := splitLines(before)
	b := splitLines(after)
	truncated := false
	if len(a) > MaxDiffLines {
		a = a[:MaxDiffLines]
		truncated = true
	}
	if len(b) > MaxDiffLines {
		b = b[:MaxDiffLines]
		truncated = true
	}

	ops := myersOps(a, b)
	added, removed := 0, 0
	for _, op := range ops {
		switch op.kind {
		case "add":
			added++
		case "del":
			removed++
		}
	}
	hunks := buildHunks(ops, 3)
	unified := formatUnified(hunks, oldLabel, newLabel, truncated)
	return DiffResult{
		Changed:   added > 0 || removed > 0 || truncated,
		Added:     added,
		Removed:   removed,
		Truncated: truncated,
		Unified:   unified,
		Hunks:     hunks,
	}
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.TrimSuffix(s, "\n")
	return strings.Split(s, "\n")
}

func myersOps(a, b []string) []rawOp {
	n, m := len(a), len(b)
	maxD := n + m
	const maxTrace = 2000
	if maxD == 0 {
		return nil
	}
	if maxD > maxTrace {
		pre := 0
		for pre < n && pre < m && a[pre] == b[pre] {
			pre++
		}
		suf := 0
		for suf < n-pre && suf < m-pre && a[n-1-suf] == b[m-1-suf] {
			suf++
		}
		if (n-pre-suf)+(m-pre-suf) > maxTrace {
			return fallbackOps(a, b, pre, suf)
		}
	}

	offset := maxD
	v := make([]int, 2*maxD+1)
	trace := make([][]int, 0, min(maxD+1, 128))

	for d := 0; d <= maxD; d++ {
		snap := make([]int, len(v))
		copy(snap, v)
		trace = append(trace, snap)
		for k := -d; k <= d; k += 2 {
			var x int
			if k == -d || (k != d && v[offset+k-1] < v[offset+k+1]) {
				x = v[offset+k+1]
			} else {
				x = v[offset+k-1] + 1
			}
			y := x - k
			for x < n && y < m && a[x] == b[y] {
				x++
				y++
			}
			v[offset+k] = x
			if x >= n && y >= m {
				return backtrack(a, b, trace, offset, d)
			}
		}
	}
	return fallbackOps(a, b, 0, 0)
}

func backtrack(a, b []string, trace [][]int, offset, d int) []rawOp {
	x, y := len(a), len(b)
	rev := make([]rawOp, 0, x+y)
	for step := d; step > 0; step-- {
		v := trace[step]
		k := x - y
		var prevK int
		if k == -step || (k != step && v[offset+k-1] < v[offset+k+1]) {
			prevK = k + 1
		} else {
			prevK = k - 1
		}
		prevX := v[offset+prevK]
		prevY := prevX - prevK
		for x > prevX && y > prevY {
			x--
			y--
			rev = append(rev, rawOp{kind: "context", text: a[x], oldN: x + 1, newN: y + 1})
		}
		if x == prevX {
			y--
			rev = append(rev, rawOp{kind: "add", text: b[y], newN: y + 1})
		} else {
			x--
			rev = append(rev, rawOp{kind: "del", text: a[x], oldN: x + 1})
		}
	}
	for x > 0 && y > 0 {
		x--
		y--
		rev = append(rev, rawOp{kind: "context", text: a[x], oldN: x + 1, newN: y + 1})
	}
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev
}

func fallbackOps(a, b []string, pre, suf int) []rawOp {
	n, m := len(a), len(b)
	ops := make([]rawOp, 0, n+m)
	for i := 0; i < pre; i++ {
		ops = append(ops, rawOp{kind: "context", text: a[i], oldN: i + 1, newN: i + 1})
	}
	for i := pre; i < n-suf; i++ {
		ops = append(ops, rawOp{kind: "del", text: a[i], oldN: i + 1})
	}
	for j := pre; j < m-suf; j++ {
		ops = append(ops, rawOp{kind: "add", text: b[j], newN: j + 1})
	}
	for k := 0; k < suf; k++ {
		oi := n - suf + k
		ni := m - suf + k
		ops = append(ops, rawOp{kind: "context", text: a[oi], oldN: oi + 1, newN: ni + 1})
	}
	return ops
}

func buildHunks(ops []rawOp, ctxLines int) []Hunk {
	if len(ops) == 0 {
		return []Hunk{}
	}
	type span struct{ start, end int }
	var spans []span
	for i, op := range ops {
		if op.kind == "context" {
			continue
		}
		s := max(0, i-ctxLines)
		e := min(len(ops), i+ctxLines+1)
		if len(spans) > 0 && s <= spans[len(spans)-1].end {
			spans[len(spans)-1].end = max(spans[len(spans)-1].end, e)
		} else {
			spans = append(spans, span{start: s, end: e})
		}
	}
	if len(spans) == 0 {
		return []Hunk{}
	}
	hunks := make([]Hunk, 0, len(spans))
	for _, sp := range spans {
		slice := ops[sp.start:sp.end]
		h := Hunk{Lines: make([]DiffLine, 0, len(slice))}
		oldStart, newStart := 0, 0
		oldCount, newCount := 0, 0
		for _, op := range slice {
			h.Lines = append(h.Lines, DiffLine{Kind: op.kind, Text: op.text})
			if op.kind != "add" {
				if oldStart == 0 {
					oldStart = op.oldN
				}
				oldCount++
			}
			if op.kind != "del" {
				if newStart == 0 {
					newStart = op.newN
				}
				newCount++
			}
		}
		h.OldStart, h.OldCount = oldStart, oldCount
		h.NewStart, h.NewCount = newStart, newCount
		hunks = append(hunks, h)
	}
	return hunks
}

func formatUnified(hunks []Hunk, oldLabel, newLabel string, truncated bool) string {
	if len(hunks) == 0 && !truncated {
		return ""
	}
	if oldLabel == "" {
		oldLabel = "a/current"
	}
	if newLabel == "" {
		newLabel = "b/proposed"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "--- %s\n+++ %s\n", oldLabel, newLabel)
	for _, h := range hunks {
		fmt.Fprintf(&b, "@@ -%d,%d +%d,%d @@\n", h.OldStart, h.OldCount, h.NewStart, h.NewCount)
		for _, ln := range h.Lines {
			switch ln.Kind {
			case "add":
				b.WriteByte('+')
			case "del":
				b.WriteByte('-')
			default:
				b.WriteByte(' ')
			}
			b.WriteString(ln.Text)
			b.WriteByte('\n')
		}
	}
	if truncated {
		b.WriteString("... (diff truncated at line limit)\n")
	}
	return b.String()
}
