package unixhttp

import (
	"context"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func serve(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "s.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock
}

func TestDo(t *testing.T) {
	sock := serve(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Seen", r.Method+" "+r.URL.RequestURI()+" "+r.Header.Get("Content-Type"))
		w.WriteHeader(http.StatusTeapot)
		_, _ = w.Write(append([]byte("echo:"), b...))
	})
	res, err := Client{Socket: sock}.Do(context.Background(), http.MethodPost, "/x?a=1", "text/plain", []byte("hi"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != http.StatusTeapot || res.OK() || string(res.Body) != "echo:hi" || res.Cut || res.Header.Get("X-Seen") != "POST /x?a=1 text/plain" {
		t.Fatalf("%+v", res)
	}
}

func TestDoLimitCuts(t *testing.T) {
	sock := serve(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(strings.Repeat("a", 100))) })
	res, err := Client{Socket: sock, Limit: 10}.Do(context.Background(), http.MethodGet, "/", "", nil)
	if err != nil || !res.OK() || len(res.Body) != 10 || !res.Cut {
		t.Fatalf("%+v %v", res, err)
	}
	res, err = Client{Socket: sock, Limit: 100}.Do(context.Background(), http.MethodGet, "/", "", nil)
	if err != nil || len(res.Body) != 100 || res.Cut {
		t.Fatalf("exact limit: %+v %v", res, err)
	}
}

func TestDoTimeoutAndAbsentSocket(t *testing.T) {
	sock := serve(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(time.Second):
		}
	})
	if _, err := (Client{Socket: sock, Timeout: 50 * time.Millisecond}).Do(context.Background(), http.MethodGet, "/", "", nil); err == nil {
		t.Fatal("slow server: want a timeout")
	}
	if _, err := (Client{Socket: filepath.Join(t.TempDir(), "none")}).Do(context.Background(), http.MethodGet, "/", "", nil); err == nil {
		t.Fatal("absent socket: want an error")
	}
}

func TestStream(t *testing.T) {
	sock := serve(t, func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i < 3; i++ {
			_, _ = w.Write([]byte("tick\n"))
			w.(http.Flusher).Flush()
			time.Sleep(10 * time.Millisecond)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := Client{Socket: sock, Timeout: time.Millisecond}.Stream(ctx, http.MethodGet, "/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil || string(b) != "tick\ntick\ntick\n" {
		t.Fatalf("%q %v (the Do timeout must not bound a stream)", b, err)
	}
}
