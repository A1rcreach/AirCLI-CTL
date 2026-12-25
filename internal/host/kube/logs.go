package kube

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/bounded"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/cursor"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// maxPodLog bounds what one container's log answer may hold.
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
// lines after Cursor (an opaque cursor.Token encoding nanosecond timestamp
// and same-nanosecond ordinal), else those since Since, else the last Tail
// lines of each container; merged deterministically by (time, pod/container,
// container line order), each prefixed with its pod (and container when a pod
// has several), bounded by MaxLines and MaxBytes (forward pagination when
// Cursor or Since is set; tail window otherwise).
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
	if q.MaxBytes > 0 && !hasCursor {
		params.Set("limitBytes", strconv.Itoa(q.MaxBytes))
	}
	var all []logLine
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
			got, err := b.podLog(ctx, c, k.Namespace, p.Metadata.Name, pq, prefix)
			if err != nil {
				return spi.LogChunk{}, err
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
		for _, l := range all {
			if cur.After(l.at.UnixNano(), l.ordinal) {
				lines = append(lines, l)
			}
		}
	} else {
		lines = all
	}

	out := spi.LogChunk{Cursor: q.Cursor, Lines: []spi.LogLine{}}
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
					lines, out.Cut = lines[:i], true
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
				lines, out.Cut = lines[i+1:], true
				break
			}
		}
	}
	for _, l := range lines {
		out.Lines = append(out.Lines, spi.LogLine{At: l.at.Unix(), Text: l.text})
	}
	if len(lines) > 0 {
		last := lines[len(lines)-1]
		enc, err := cursor.Encode(cursor.Token{AtNano: last.at.UnixNano(), Seq: last.ordinal})
		if err != nil {
			return spi.LogChunk{}, fmt.Errorf("%w: encode kube log cursor: %v", fault.Internal, err)
		}
		out.Cursor = enc
	}
	return out, nil
}

// podLog reads one container's log (a container that has not started
// yet has none).
func (b *Backend) podLog(ctx context.Context, c *client, ns, name string, q url.Values, prefix string) ([]logLine, error) {
	ctx, cancel := context.WithTimeout(ctx, CallTimeout)
	defer cancel()
	body, err := c.stream(ctx, coreAPI+"/namespaces/"+url.PathEscape(ns)+"/pods/"+url.PathEscape(name)+"/log?"+q.Encode())
	if err != nil {
		if k := fault.KindOf(err); k == fault.NotFound || k == fault.Invalid { // gone, or a container that has not started
			return nil, nil
		}
		return nil, err
	}
	defer body.Close()
	raw, err := bounded.ReadAll(body, maxPodLog)
	if err != nil {
		return nil, fault.User(fault.ServiceFailed, "err.detail.kube.kubernetes_api_read_log_pod", map[string]string{"pod": name, "detail": err.Error()}, "kubernetes API: read the log of pod %s: %v", name, err)
	}
	var out []logLine
	for idx, s := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
		ts, text, ok := strings.Cut(s, " ")
		at, err := time.Parse(time.RFC3339Nano, ts)
		if !ok || err != nil {
			continue
		}
		out = append(out, logLine{at: at, origin: prefix, container: idx, text: prefix + ": " + text})
	}
	return out, nil
}
