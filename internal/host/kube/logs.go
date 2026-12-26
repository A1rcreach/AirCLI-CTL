package kube

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/cursor"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// maxPodLog bounds what one container's log stream may yield in a single call.
// When a container's response exceeds this budget, podLog keeps all complete
// lines that fit within maxPodLog, discards the truncated tail, and marks the
// chunk Cut=true so callers can advance via Cursor without head-of-line stalls.
const maxPodLog = 4 << 20

// logLine is one line of a container's log with its full time and deterministic
// intra-container ordering metadata.
type logLine struct {
	at        time.Time
	origin    string
	container int    // 0-based line index within its container response
	ordinal   uint64 // 1-based ordinal among all merged lines sharing the same nanosecond
	text      string
}

// Logs reads the logs of the workload's pods (each container of each
// pod, coreAPI/namespaces/{ns}/pods/{pod}/log with timestamps): the
// lines after Cursor (an opaque cursor.Token encoding nanosecond timestamp,
// same-nanosecond ordinal, and a short content anchor), else those since Since,
// else the last Tail lines of each container; merged deterministically by
// (time, pod/container, container line order), each prefixed with its pod
// (and container when a pod has several), bounded by MaxLines and MaxBytes
// (forward pagination when Cursor or Since is set; tail window otherwise).
func (b *Backend) Logs(ctx context.Context, r spi.Ref, q spi.LogQuery) (spi.LogChunk, error) {
	k, err := workloadOf(r)
	if err != nil {
		return spi.LogChunk{}, err
	}
	c, err := b.api()
	if err != nil {
		return spi.LogChunk{}, err
	}
	var w workload
	if err := c.get(ctx, workloadPath(k.Namespace, k.Kind, k.Name), &w); err != nil {
		return spi.LogChunk{}, err
	}
	pods, err := b.pods(ctx, c, k.Namespace, labels(w.Spec.Selector))
	if err != nil {
		return spi.LogChunk{}, err
	}
	var cur cursor.Token
	hasCursor := q.Cursor != ""
	params := url.Values{"timestamps": {"true"}}
	switch {
	case hasCursor:
		cur, err = cursor.Decode(q.Cursor)
		if err != nil {
			return spi.LogChunk{}, fault.User(fault.Invalid, "err.detail.kube.invalid_log_cursor", map[string]string{"cursor": fmt.Sprint(q.Cursor)}, "invalid log cursor %q", q.Cursor)
		}
		after := time.Unix(0, cur.AtNano).UTC()
		params.Set("sinceTime", after.Truncate(time.Second).Format(time.RFC3339))
	case q.Since > 0:
		params.Set("sinceTime", time.Unix(q.Since, 0).UTC().Format(time.RFC3339))
	default:
		tail := q.Tail
		if tail <= 0 {
			tail = 100
		}
		params.Set("tailLines", strconv.Itoa(tail))
	}
	// Only forward limitBytes to the apiserver in tail mode (!hasCursor && Since<=0):
	// forward pagination enforces MaxBytes locally so an oversized first line is not
	// mid-line truncated before cursor advancement.
	if q.MaxBytes > 0 && !hasCursor && q.Since <= 0 {
		params.Set("limitBytes", strconv.Itoa(q.MaxBytes))
	}
	var all []logLine
	truncated := false
	for _, p := range pods {
		for _, ct := range p.Spec.Containers {
			pq := url.Values{}
			for key, v := range params {
				pq[key] = v
			}
			pq.Set("container", ct.Name)
			prefix := p.Metadata.Name
			if len(p.Spec.Containers) > 1 {
				prefix += "/" + ct.Name
			}
			got, podTrunc, err := b.podLog(ctx, c, k.Namespace, p.Metadata.Name, pq, prefix)
			if err != nil {
				return spi.LogChunk{}, err
			}
			if podTrunc {
				truncated = true
			}
			all = append(all, got...)
		}
	}
	// Deterministic total order across pods/containers and within the same nanosecond.
	sort.Slice(all, func(i, j int) bool {
		if !all[i].at.Equal(all[j].at) {
			return all[i].at.Before(all[j].at)
		}
		if all[i].origin != all[j].origin {
			return all[i].origin < all[j].origin
		}
		return all[i].container < all[j].container
	})
	// Assign 1-based ordinal within each nanosecond bucket before cursor filtering
	// so every line's ordinal is invariant across paginated fetches.
	var prevNano int64
	var sameNanoSeq uint64
	for i := range all {
		ns := all[i].at.UnixNano()
		if i == 0 || ns != prevNano {
			prevNano = ns
			sameNanoSeq = 1
		} else {
			sameNanoSeq++
		}
		all[i].ordinal = sameNanoSeq
	}

	var lines []logLine
	if hasCursor {
		lines = filterAfterCursor(all, cur)
		if truncated && len(lines) == 0 {
			b.log().Warn("kube pod log cursor stalled: response truncated at maxPodLog within a single sinceTime second",
				"namespace", k.Namespace,
				"kind", k.Kind,
				"name", k.Name,
				"since_time", params.Get("sinceTime"),
				"max_pod_log_bytes", maxPodLog,
			)
		}
	} else {
		lines = all
	}

	out := spi.LogChunk{Cursor: q.Cursor, Lines: []spi.LogLine{}, Cut: truncated}
	forward := hasCursor || q.Since > 0
	if forward {
		if q.MaxLines > 0 && len(lines) > q.MaxLines {
			lines, out.Cut = lines[:q.MaxLines], true
		}
		if q.MaxBytes > 0 {
			size := 0
			for i := 0; i < len(lines); i++ {
				size += len(lines[i].text) + 1
				if size > q.MaxBytes {
					// Always emit at least the first line in forward mode so Cursor
					// advances past an oversized line instead of stalling forever.
					if i == 0 {
						lines, out.Cut = lines[:1], true
					} else {
						lines, out.Cut = lines[:i], true
					}
					break
				}
			}
		}
	} else {
		if q.MaxLines > 0 && len(lines) > q.MaxLines {
			lines, out.Cut = lines[len(lines)-q.MaxLines:], true
		}
		size := 0
		for i := len(lines) - 1; i >= 0 && q.MaxBytes > 0; i-- {
			size += len(lines[i].text) + 1
			if size > q.MaxBytes {
				if i == len(lines)-1 {
					lines, out.Cut = lines[len(lines)-1:], true
				} else {
					lines, out.Cut = lines[i+1:], true
				}
				break
			}
		}
	}
	for _, l := range lines {
		out.Lines = append(out.Lines, spi.LogLine{At: l.at.Unix(), Text: l.text})
	}
	if len(lines) > 0 {
		last := lines[len(lines)-1]
		// Tag tail-originated cursors with "t-" because Kubernetes tailLines may
		// have dropped earlier lines sharing last.at, shifting last.ordinal left
		// relative to the full sinceTime response on the follow-up Cursor fetch.
		keyPrefix := "e-"
		if !forward {
			keyPrefix = "t-"
		}
		enc, err := cursor.Encode(cursor.Token{
			AtNano: last.at.UnixNano(),
			Seq:    last.ordinal,
			Key:    keyPrefix + lineKey(last.text),
		})
		if err != nil {
			return spi.LogChunk{}, fmt.Errorf("%w: encode kube log cursor: %v", fault.Internal, err)
		}
		out.Cursor = enc
	}
	return out, nil
}

// lineKey returns a 16-char lowercase hex digest of a formatted log line for
// anchoring same-nanosecond cursor boundaries.
func lineKey(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:8])
}

// filterAfterCursor returns all lines strictly after cur. For lines sharing
// cur.AtNano, it uses the content anchor stored in cur.Key to compensate for
// Kubernetes tailLines truncating earlier lines at cur.AtNano (note: if a
// container emits byte-identical lines within the exact same nanosecond both
// before and after a Tail call, Kubernetes tailLines provides no pre-truncation
// offset so the backward anchor favors avoiding duplicate delivery).
func filterAfterCursor(all []logLine, cur cursor.Token) []logLine {
	var out []logLine
	sameStart, sameEnd := -1, -1
	for i := range all {
		ns := all[i].at.UnixNano()
		if ns == cur.AtNano {
			if sameStart < 0 {
				sameStart = i
			}
			sameEnd = i + 1
		}
	}
	if sameStart >= 0 {
		same := all[sameStart:sameEnd]
		skip := skipSameNano(same, cur)
		out = append(out, same[skip:]...)
	}
	for i := range all {
		if all[i].at.UnixNano() > cur.AtNano {
			out = append(out, all[i])
		}
	}
	return out
}

func skipSameNano(same []logLine, cur cursor.Token) int {
	n := len(same)
	if cur.Seq == 0 {
		return 0
	}
	if cur.Seq > uint64(n) {
		return n
	}
	fallback := int(cur.Seq)
	minIdx := int(cur.Seq) - 1
	if want, ok := strings.CutPrefix(cur.Key, "t-"); ok {
		for i := n - 1; i >= minIdx; i-- {
			if lineKey(same[i].text) == want {
				return i + 1
			}
		}
		return fallback
	}
	if want, ok := strings.CutPrefix(cur.Key, "e-"); ok {
		if cur.Seq <= uint64(n) && lineKey(same[cur.Seq-1].text) == want {
			return int(cur.Seq)
		}
		for i := minIdx; i < n; i++ {
			if lineKey(same[i].text) == want {
				return i + 1
			}
		}
		return fallback
	}
	return fallback
}

// podLog streams one container's log up to maxPodLog bytes (a container that
// has not started yet has none). When the stream exceeds maxPodLog, it retains
// all complete lines within the budget, drops the partial tail line (or keeps a
// single capped prefix if the very first line itself exceeds maxPodLog), and
// returns truncated=true.
func (b *Backend) podLog(ctx context.Context, c *client, ns, name string, q url.Values, prefix string) ([]logLine, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, CallTimeout)
	defer cancel()
	body, err := c.stream(ctx, coreAPI+"/namespaces/"+url.PathEscape(ns)+"/pods/"+url.PathEscape(name)+"/log?"+q.Encode())
	if err != nil {
		if k := fault.KindOf(err); k == fault.NotFound || k == fault.Invalid { // gone, or a container that has not started
			return nil, false, nil
		}
		return nil, false, err
	}
	defer body.Close()

	lr := &io.LimitedReader{R: body, N: maxPodLog + 1}
	br := bufio.NewReaderSize(lr, 32*1024)
	var (
		out       []logLine
		total     int64
		idx       int
		truncated bool
	)
	for {
		rawLine, rerr := br.ReadBytes('\n')
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			return nil, false, fault.User(fault.ServiceFailed, "err.detail.kube.kubernetes_api_read_log_pod", map[string]string{"pod": name, "detail": rerr.Error()}, "kubernetes API: read the log of pod %s: %v", name, rerr)
		}
		if len(rawLine) == 0 && errors.Is(rerr, io.EOF) {
			break
		}
		if total+int64(len(rawLine)) > maxPodLog {
			truncated = true
			// If even the very first line exceeds maxPodLog, keep its capped
			// prefix (when timestamp-parseable) so callers still make progress
			// without OOM or head-of-line stall.
			if len(out) == 0 {
				if int64(len(rawLine)) > maxPodLog {
					rawLine = rawLine[:maxPodLog]
				}
				if line, ok := parseLogLine(rawLine, prefix, idx); ok {
					out = append(out, line)
				}
			}
			break
		}
		total += int64(len(rawLine))
		if line, ok := parseLogLine(rawLine, prefix, idx); ok {
			out = append(out, line)
			idx++
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
	}
	return out, truncated, nil
}

func parseLogLine(rawLine []byte, prefix string, idx int) (logLine, bool) {
	s := strings.TrimRight(string(rawLine), "\r\n")
	ts, text, ok := strings.Cut(s, " ")
	if !ok {
		return logLine{}, false
	}
	at, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return logLine{}, false
	}
	return logLine{at: at, origin: prefix, container: idx, text: prefix + ": " + text}, true
}
