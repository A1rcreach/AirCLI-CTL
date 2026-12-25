package kube

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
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
