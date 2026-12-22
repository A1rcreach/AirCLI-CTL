package kube

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// maxPodLog bounds what one container's log answer may hold.
const maxPodLog = 4 << 20

// logLine is one line of a container's log with its full time.
type logLine struct {
	at   time.Time
	text string
}

// Logs reads the logs of the workload's pods (each container of each
// pod, coreAPI/namespaces/{ns}/pods/{pod}/log with timestamps): the
// lines after Cursor (a follow: an RFC 3339 time, the last line's), else
// those since Since, else the last Tail lines of each container; merged
// by time, each prefixed with its pod (and container when a pod has
// several), at most MaxLines (the last ones; Cut).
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
	var after time.Time
	params := url.Values{"timestamps": {"true"}}
	switch {
	case q.Cursor != "":
		if after, err = time.Parse(time.RFC3339Nano, q.Cursor); err != nil {
			return spi.LogChunk{}, fault.User(fault.Invalid, "err.detail.kube.invalid_log_cursor", map[string]string{"cursor": fmt.Sprint(q.Cursor)}, "invalid log cursor %q", q.Cursor)
		}
		params.Set("sinceTime", after.UTC().Truncate(time.Second).Format(time.RFC3339))
	case q.Since > 0:
		params.Set("sinceTime", time.Unix(q.Since, 0).UTC().Format(time.RFC3339))
	default:
		tail := q.Tail
		if tail <= 0 {
			tail = 100
		}
		params.Set("tailLines", strconv.Itoa(tail))
	}
	if q.MaxBytes > 0 {
		params.Set("limitBytes", strconv.Itoa(q.MaxBytes))
	}
	var lines []logLine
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
			for _, l := range got {
				if l.at.After(after) {
					lines = append(lines, l)
				}
			}
		}
	}
	sort.SliceStable(lines, func(i, j int) bool { return lines[i].at.Before(lines[j].at) })
	out := spi.LogChunk{Cursor: q.Cursor, Lines: []spi.LogLine{}}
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
	for _, l := range lines {
		out.Lines = append(out.Lines, spi.LogLine{At: l.at.Unix(), Text: l.text})
	}
	if len(lines) > 0 {
		out.Cursor = lines[len(lines)-1].at.UTC().Format(time.RFC3339Nano)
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
	raw, err := io.ReadAll(io.LimitReader(body, maxPodLog))
	if err != nil {
		return nil, fault.User(fault.ServiceFailed, "err.detail.kube.kubernetes_api_read_log_pod", map[string]string{"pod": name, "detail": err.Error()}, "kubernetes API: read the log of pod %s: %v", name, err)
	}
	var out []logLine
	for _, s := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
		ts, text, ok := strings.Cut(s, " ")
		at, err := time.Parse(time.RFC3339Nano, ts)
		if !ok || err != nil {
			continue
		}
		out = append(out, logLine{at: at, text: prefix + ": " + text})
	}
	return out, nil
}
