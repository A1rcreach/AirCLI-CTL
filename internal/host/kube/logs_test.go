package kube

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/cursor"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakekube"
)

func TestLogsSameNanosecondPaginationNoLossOrDuplicates(t *testing.T) {
	ctx := context.Background()
	s, b := serve(t, state())
	base := time.Unix(1796112000, 123456789).UTC()
	s.Update("deployment", "default", "web", func(w *fakekube.Workload) {
		w.Replicas = 1
		w.Logs = []fakekube.LogEntry{
			{At: base, Text: "line-1"},
			{At: base, Text: "line-2"},
			{At: base, Text: "line-3"},
			{At: base, Text: "line-4"},
			{At: base, Text: "line-5"},
			{At: base.Add(time.Nanosecond), Text: "line-6"},
		}
	})
	web := ref("deployment", "default", "web", 1)

	// Legacy raw RFC3339Nano cursor MUST be rejected (zero backward compatibility).
	if _, err := b.Logs(ctx, web, spi.LogQuery{Cursor: base.Format(time.RFC3339Nano)}); !errors.Is(err, fault.Invalid) {
		t.Fatalf("legacy RFC3339Nano cursor err = %v, want fault.Invalid", err)
	}

	// Paginate forward 2 lines at a time from Since across 5 same-nanosecond lines + 1 next-ns line.
	var collected []string
	ch, err := b.Logs(ctx, web, spi.LogQuery{Since: base.Unix(), MaxLines: 2})
	if err != nil {
		t.Fatalf("page 1: %v", err)
	}
	for _, l := range ch.Lines {
		collected = append(collected, l.Text)
	}
	if !ch.Cut || len(ch.Lines) != 2 {
		t.Fatalf("page 1 expected 2 lines + Cut=true, got %+v", ch)
	}
	cur := ch.Cursor
	for i := 0; i < 10; i++ {
		next, err := b.Logs(ctx, web, spi.LogQuery{Cursor: cur, MaxLines: 2})
		if err != nil {
			t.Fatalf("page %d: %v", i+2, err)
		}
		if len(next.Lines) == 0 {
			if next.Cursor != cur {
				t.Fatalf("idle page changed cursor: got %q want %q", next.Cursor, cur)
			}
			break
		}
		for _, l := range next.Lines {
			collected = append(collected, l.Text)
		}
		cur = next.Cursor
	}

	want := []string{
		"web-93b7c-0: line-1",
		"web-93b7c-0: line-2",
		"web-93b7c-0: line-3",
		"web-93b7c-0: line-4",
		"web-93b7c-0: line-5",
		"web-93b7c-0: line-6",
	}
	if !slices.Equal(collected, want) {
		t.Fatalf("collected = %v, want %v", collected, want)
	}

	// Append another line at the exact same nanosecond as line-6 and verify follow catches it without duplicates.
	s.Update("deployment", "default", "web", func(w *fakekube.Workload) {
		w.Logs = append(w.Logs, fakekube.LogEntry{At: base.Add(time.Nanosecond), Text: "line-7-same-ns"})
	})
	more, err := b.Logs(ctx, web, spi.LogQuery{Cursor: cur, MaxLines: 10})
	if err != nil {
		t.Fatalf("follow same-ns append: %v", err)
	}
	if len(more.Lines) != 1 || more.Lines[0].Text != "web-93b7c-0: line-7-same-ns" {
		t.Fatalf("follow same-ns append got %+v", more.Lines)
	}
}

func TestLogsOverMaxPodLogCursorAndTailStreamCleanly(t *testing.T) {
	ctx := context.Background()
	s, b := serve(t, state())
	base := time.Unix(1796112000, 0).UTC()
	// Build > 4 MiB of multi-line logs (~5 MiB: 5200 lines x ~1 KiB each)
	// spanning multiple seconds so follow-up cursor pagination can advance.
	payload := strings.Repeat("x", 1000)
	entries := make([]fakekube.LogEntry, 0, 5200)
	for i := 0; i < 5200; i++ {
		entries = append(entries, fakekube.LogEntry{
			At:   base.Add(time.Duration(i) * time.Millisecond),
			Text: fmt.Sprintf("msg-%05d-%s-END", i, payload),
		})
	}
	s.Update("deployment", "default", "web", func(w *fakekube.Workload) {
		w.Replicas = 1
		w.Logs = entries
	})
	web := ref("deployment", "default", "web", 1)

	// 1) Tail query with > 4 MiB container log must NOT error and must set Cut=true.
	tailChunk, err := b.Logs(ctx, web, spi.LogQuery{Tail: 5200})
	if err != nil {
		t.Fatalf("tail > 4MiB failed: %v", err)
	}
	if !tailChunk.Cut {
		t.Fatalf("tail > 4MiB expected Cut=true")
	}
	if len(tailChunk.Lines) == 0 {
		t.Fatalf("tail > 4MiB returned 0 lines")
	}
	for i, l := range tailChunk.Lines {
		if !strings.HasSuffix(l.Text, "-END") {
			t.Fatalf("tail line %d appears truncated mid-line: %q", i, l.Text[:min(80, len(l.Text))])
		}
	}

	// 2) Cursor query with > 4 MiB container log must NOT error, must return
	//    only complete lines, set Cut=true, and advance Cursor on the next call.
	firstPage, err := b.Logs(ctx, web, spi.LogQuery{Since: base.Unix(), MaxLines: 1})
	if err != nil {
		t.Fatalf("initial since page: %v", err)
	}
	curPage1, err := b.Logs(ctx, web, spi.LogQuery{Cursor: firstPage.Cursor})
	if err != nil {
		t.Fatalf("cursor > 4MiB failed: %v", err)
	}
	if !curPage1.Cut {
		t.Fatalf("cursor > 4MiB expected Cut=true")
	}
	if len(curPage1.Lines) == 0 {
		t.Fatalf("cursor > 4MiB returned 0 lines")
	}
	if curPage1.Cursor == "" || curPage1.Cursor == firstPage.Cursor {
		t.Fatalf("cursor > 4MiB did not advance cursor: %q -> %q", firstPage.Cursor, curPage1.Cursor)
	}
	for i, l := range curPage1.Lines {
		if !strings.HasSuffix(l.Text, "-END") {
			t.Fatalf("cursor page 1 line %d appears truncated mid-line", i)
		}
	}
	// Follow up using curPage1.Cursor: must advance to the remaining lines and finish cleanly.
	curPage2, err := b.Logs(ctx, web, spi.LogQuery{Cursor: curPage1.Cursor})
	if err != nil {
		t.Fatalf("cursor follow-up page failed: %v", err)
	}
	if len(curPage2.Lines) == 0 {
		t.Fatalf("cursor follow-up returned 0 lines, expected remaining lines")
	}
	if curPage2.Lines[0].Text == curPage1.Lines[len(curPage1.Lines)-1].Text {
		t.Fatalf("cursor follow-up duplicated last line of previous page")
	}
	lastWant := fmt.Sprintf("web-93b7c-0: msg-%05d-%s-END", 5199, payload)
	if curPage2.Lines[len(curPage2.Lines)-1].Text != lastWant {
		t.Fatalf("cursor follow-up did not reach final log line")
	}
}

func TestLogsForwardOversizedFirstLineAdvancesCursor(t *testing.T) {
	ctx := context.Background()
	s, b := serve(t, state())
	base := time.Unix(1796112000, 0).UTC()
	bigText := strings.Repeat("A", 500)
	s.Update("deployment", "default", "web", func(w *fakekube.Workload) {
		w.Replicas = 1
		w.Logs = []fakekube.LogEntry{
			{At: base, Text: bigText},
			{At: base.Add(time.Second), Text: "small-after"},
		}
	})
	web := ref("deployment", "default", "web", 1)

	// MaxBytes is smaller than the first line: forward mode must still emit it
	// with Cut=true and advance Cursor so the next call reaches "small-after".
	p1, err := b.Logs(ctx, web, spi.LogQuery{Since: base.Unix(), MaxBytes: 64})
	if err != nil {
		t.Fatalf("page 1: %v", err)
	}
	if !p1.Cut || len(p1.Lines) != 1 || !strings.HasSuffix(p1.Lines[0].Text, bigText) {
		t.Fatalf("page 1 = %+v, want 1 oversized line with Cut=true", p1)
	}
	if p1.Cursor == "" {
		t.Fatalf("page 1 cursor empty")
	}

	p2, err := b.Logs(ctx, web, spi.LogQuery{Cursor: p1.Cursor, MaxBytes: 64})
	if err != nil {
		t.Fatalf("page 2: %v", err)
	}
	if len(p2.Lines) != 1 || p2.Lines[0].Text != "web-93b7c-0: small-after" {
		t.Fatalf("page 2 = %+v, want small-after", p2)
	}
	if p2.Cursor == p1.Cursor {
		t.Fatalf("cursor did not advance on page 2")
	}
}

func TestLogsTailToCursorSameNanosecondBoundaryNoDuplicates(t *testing.T) {
	ctx := context.Background()
	s, b := serve(t, state())
	base := time.Unix(1796112000, 987654321).UTC()
	s.Update("deployment", "default", "web", func(w *fakekube.Workload) {
		w.Replicas = 1
		w.Logs = []fakekube.LogEntry{
			{At: base, Text: "same-ns-1"},
			{At: base, Text: "same-ns-2"},
			{At: base, Text: "same-ns-3"},
			{At: base, Text: "same-ns-4"},
			{At: base, Text: "same-ns-5"},
		}
	})
	web := ref("deployment", "default", "web", 1)

	// Tail=2 causes Kubernetes tailLines to return only same-ns-4 and same-ns-5.
	tailChunk, err := b.Logs(ctx, web, spi.LogQuery{Tail: 2})
	if err != nil {
		t.Fatalf("tail: %v", err)
	}
	if len(tailChunk.Lines) != 2 ||
		tailChunk.Lines[0].Text != "web-93b7c-0: same-ns-4" ||
		tailChunk.Lines[1].Text != "web-93b7c-0: same-ns-5" {
		t.Fatalf("tail lines = %+v", tailChunk.Lines)
	}

	// Follow immediately with Cursor (no new lines): must NOT re-emit same-ns-3..5.
	idle, err := b.Logs(ctx, web, spi.LogQuery{Cursor: tailChunk.Cursor})
	if err != nil {
		t.Fatalf("cursor idle: %v", err)
	}
	if len(idle.Lines) != 0 {
		t.Fatalf("cursor idle re-emitted lines: %+v", idle.Lines)
	}

	// Append a new line at the EXACT same nanosecond and follow: must return ONLY same-ns-6.
	s.Update("deployment", "default", "web", func(w *fakekube.Workload) {
		w.Logs = append(w.Logs, fakekube.LogEntry{At: base, Text: "same-ns-6"})
	})
	next, err := b.Logs(ctx, web, spi.LogQuery{Cursor: tailChunk.Cursor})
	if err != nil {
		t.Fatalf("cursor next: %v", err)
	}
	if len(next.Lines) != 1 || next.Lines[0].Text != "web-93b7c-0: same-ns-6" {
		t.Fatalf("cursor next = %+v, want only same-ns-6", next.Lines)
	}
}

func TestLogsMultiPodOneOverMaxPodLogPreservesHealthyPod(t *testing.T) {
	base := time.Unix(1796112000, 0).UTC()
	bigLine := strings.Repeat("Z", 1024)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case workloadPath("default", "deployment", "web"):
			_, _ = w.Write([]byte(`{"metadata":{"name":"web","namespace":"default"},"spec":{"selector":{"matchLabels":{"app":"web"}}}}`))
		case coreAPI + "/namespaces/default/pods":
			_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"web-noisy"},"spec":{"containers":[{"name":"app"}]}},{"metadata":{"name":"web-healthy"},"spec":{"containers":[{"name":"app"}]}}]}`))
		case coreAPI + "/namespaces/default/pods/web-noisy/log":
			w.Header().Set("Content-Type", "text/plain")
			for i := 0; i < 4500; i++ {
				fmt.Fprintf(w, "%s noisy-%04d-%s\n", base.Add(time.Duration(i)*time.Millisecond).Format(time.RFC3339Nano), i, bigLine)
			}
		case coreAPI + "/namespaces/default/pods/web-healthy/log":
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprintf(w, "%s healthy-ok\n", base.Add(10*time.Second).Format(time.RFC3339Nano))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	caB64 := base64.StdEncoding.EncodeToString(caPEM)
	cfgPath := config(t, srv.URL, "    certificate-authority-data: "+caB64+"\n", "    token: test\n", 0o600)
	b := &Backend{Kubeconfig: cfgPath, Clock: clock.System{}}

	ch, err := b.Logs(context.Background(), ref("deployment", "default", "web", 1), spi.LogQuery{Since: base.Unix()})
	if err != nil {
		t.Fatalf("multi-pod logs failed: %v", err)
	}
	if !ch.Cut {
		t.Fatalf("expected Cut=true when one pod exceeds maxPodLog")
	}
	var sawNoisy, sawHealthy bool
	for _, l := range ch.Lines {
		if strings.HasPrefix(l.Text, "web-noisy: ") {
			sawNoisy = true
		}
		if l.Text == "web-healthy: healthy-ok" {
			sawHealthy = true
		}
	}
	if !sawNoisy || !sawHealthy {
		t.Fatalf("expected logs from both pods, sawNoisy=%v sawHealthy=%v", sawNoisy, sawHealthy)
	}
}

func TestSkipSameNanoOverflowAndZeroGuards(t *testing.T) {
	lines := []logLine{{text: "a"}, {text: "b"}, {text: "c"}}
	if got := skipSameNano(lines, cursor.Token{Seq: 0, Key: "e-deadbeef"}); got != 0 {
		t.Fatalf("Seq=0 -> %d, want 0", got)
	}
	// MaxUint64 cast to int would overflow to -1 if not guarded before minIdx computation.
	if got := skipSameNano(lines, cursor.Token{Seq: ^uint64(0), Key: "e-" + lineKey("a")}); got != len(lines) {
		t.Fatalf("Seq=MaxUint64 -> %d, want %d", got, len(lines))
	}
	if got := skipSameNano(lines, cursor.Token{Seq: uint64(len(lines)) + 5, Key: "t-" + lineKey("a")}); got != len(lines) {
		t.Fatalf("Seq>len -> %d, want %d", got, len(lines))
	}
}

func TestFakeKubeHonorsLimitBytes(t *testing.T) {
	ctx := context.Background()
	s, b := serve(t, state())
	base := time.Unix(1796112000, 0).UTC()
	s.Update("deployment", "default", "web", func(w *fakekube.Workload) {
		w.Replicas = 1
		w.Logs = []fakekube.LogEntry{
			{At: base, Text: strings.Repeat("a", 80)},
			{At: base.Add(time.Second), Text: strings.Repeat("b", 80)},
			{At: base.Add(2 * time.Second), Text: strings.Repeat("c", 80)},
		}
	})
	chunk, err := b.Logs(ctx, ref("deployment", "default", "web", 1), spi.LogQuery{Tail: 10, MaxBytes: 120})
	if err != nil {
		t.Fatalf("Logs with MaxBytes: %v", err)
	}
	if len(chunk.Lines) != 1 || !strings.Contains(chunk.Lines[0].Text, strings.Repeat("a", 80)) {
		t.Fatalf("expected only first line under limitBytes=120, got %+v", chunk.Lines)
	}
}

func TestLogsCursorStallOverMaxPodLogSingleSecondEmitsWarn(t *testing.T) {
	ctx := context.Background()
	s, b := serve(t, state())
	var logBuf bytes.Buffer
	b.Log = slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	base := time.Unix(1796112000, 0).UTC()
	bigText := strings.Repeat("x", 4096)
	entries := make([]fakekube.LogEntry, 0, 1100)
	for i := 0; i < 1100; i++ {
		entries = append(entries, fakekube.LogEntry{
			At:   base.Add(time.Duration(i) * time.Microsecond),
			Text: bigText,
		})
	}
	s.Update("deployment", "default", "web", func(w *fakekube.Workload) {
		w.Replicas = 1
		w.Logs = entries
	})
	web := ref("deployment", "default", "web", 1)

	p1, err := b.Logs(ctx, web, spi.LogQuery{Since: base.Unix(), MaxLines: 2000})
	if err != nil {
		t.Fatalf("page 1: %v", err)
	}
	if !p1.Cut || len(p1.Lines) == 0 {
		t.Fatalf("expected truncated first page, got cut=%v lines=%d", p1.Cut, len(p1.Lines))
	}
	p2, err := b.Logs(ctx, web, spi.LogQuery{Cursor: p1.Cursor})
	if err != nil {
		t.Fatalf("page 2: %v", err)
	}
	if !p2.Cut || len(p2.Lines) != 0 {
		t.Fatalf("expected stalled empty truncated page 2, got cut=%v lines=%d", p2.Cut, len(p2.Lines))
	}
	if !strings.Contains(logBuf.String(), "kube pod log cursor stalled") {
		t.Fatalf("expected Warn log on single-second >4MiB cursor stall, got %q", logBuf.String())
	}
}
