package s3

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
)

type fakeS3 struct {
	mu             sync.Mutex
	objects        map[string][]byte
	uploads        map[string]map[int][]byte
	aborted        []string
	ignoreIfNone   bool
	r2LockedPrefix string
	nextUploadID   int
}

func newFakeS3() *fakeS3 {
	return &fakeS3{
		objects: map[string][]byte{},
		uploads: map[string]map[int][]byte{},
	}
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := strings.TrimPrefix(r.URL.Path, "/testbucket/")
	q := r.URL.Query()

	switch {
	case r.Method == http.MethodPost && q.Has("uploads"):
		f.nextUploadID++
		uid := fmt.Sprintf("up-%d", f.nextUploadID)
		f.uploads[uid] = map[int][]byte{}
		fmt.Fprintf(w, "<InitiateMultipartUploadResult><UploadId>%s</UploadId></InitiateMultipartUploadResult>", uid)
	case r.Method == http.MethodPut && q.Has("uploadId"):
		uid := q.Get("uploadId")
		var pn int
		_, _ = fmt.Sscanf(q.Get("partNumber"), "%d", &pn)
		b, _ := io.ReadAll(r.Body)
		f.uploads[uid][pn] = b
		w.Header().Set("ETag", fmt.Sprintf("\"etag-%d\"", pn))
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodPost && q.Has("uploadId"):
		uid := q.Get("uploadId")
		if r.Header.Get("If-None-Match") == "*" && !f.ignoreIfNone {
			if _, exists := f.objects[key]; exists {
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
		}
		var out bytes.Buffer
		for i := 1; i <= len(f.uploads[uid]); i++ {
			out.Write(f.uploads[uid][i])
		}
		f.objects[key] = out.Bytes()
		delete(f.uploads, uid)
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodDelete && q.Has("uploadId"):
		uid := q.Get("uploadId")
		delete(f.uploads, uid)
		f.aborted = append(f.aborted, uid)
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPut:
		if r.Header.Get("If-None-Match") == "*" && !f.ignoreIfNone {
			if _, exists := f.objects[key]; exists {
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
		}
		b, _ := io.ReadAll(r.Body)
		f.objects[key] = b
		w.Header().Set("ETag", "\"etag-put\"")
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodHead:
		b, ok := f.objects[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(b)))
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodGet && q.Get("list-type") == "2":
		prefix := q.Get("prefix")
		var sb strings.Builder
		sb.WriteString("<ListBucketResult><IsTruncated>false</IsTruncated>")
		for k, v := range f.objects {
			if strings.HasPrefix(k, prefix) {
				fmt.Fprintf(&sb, "<Contents><Key>%s</Key><Size>%d</Size></Contents>", k, len(v))
			}
		}
		sb.WriteString("</ListBucketResult>")
		_, _ = io.WriteString(w, sb.String())
	case r.Method == http.MethodGet:
		b, ok := f.objects[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
	case r.Method == http.MethodDelete:
		if f.r2LockedPrefix != "" && strings.HasPrefix(key, f.r2LockedPrefix) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, "<Error><Code>ObjectLockedByBucketPolicy</Code><Message>locked</Message></Error>")
			return
		}
		delete(f.objects, key)
		w.WriteHeader(http.StatusNoContent)
	}
}

func TestS3StoreMultipartConditionalAndR2Lock(t *testing.T) {
	srv := newFakeS3()
	srv.r2LockedPrefix = "locked/"
	ts := httptest.NewServer(srv)
	defer ts.Close()

	tg := dbackup.Target{
		ID:                "t1",
		Name:              "s3-test",
		Kind:              dbackup.TargetS3,
		ConfigJSON:        fmt.Sprintf(`{"endpoint":%q,"bucket":"testbucket","region":"auto","prefix":"","addressing":"path"}`, ts.URL),
		TransferMode:      dbackup.TransferHubRelay,
		NetworkScope:      dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired,
		RetentionLockJSON: `{"mode":"provider_managed"}`,
	}
	sec := []byte(`{"access_key_id":"AKIA","secret_access_key":"SECRET"}`)
	st, err := Open(tg, sec, clock.System{}, ids.Random{}, Options{AllowLoopback: true, PartSize: 64})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Probe passes with 412 support.
	rep, err := st.Probe(ctx)
	if err != nil || !rep.ConditionalCreateSupported {
		t.Fatalf("probe = (%+v, %v)", rep, err)
	}

	// Multipart upload (> 64 bytes) + CreateOnly 412 on second write.
	data := bytes.Repeat([]byte("A"), 200)
	if _, err := st.PutStream(ctx, "pol/s1.acbk", bytes.NewReader(data), port.PutOptions{CreateOnly: true}); err != nil {
		t.Fatalf("multipart put: %v", err)
	}
	if _, err := st.PutStream(ctx, "pol/s1.acbk", bytes.NewReader(data), port.PutOptions{CreateOnly: true}); !errors.Is(err, port.ErrBlobPrecondition) {
		t.Fatalf("expected 412 ErrBlobPrecondition on multipart duplicate, got %v", err)
	}
	// Verify aborted on 412!
	srv.mu.Lock()
	abortedCount := len(srv.aborted)
	srv.mu.Unlock()
	if abortedCount == 0 {
		t.Fatal("expected AbortMultipartUpload after 412")
	}

	// R2 provider_managed ObjectLockedByBucketPolicy -> ErrBlobLocked.
	if _, err := st.PutStream(ctx, "locked/s2.acbk", bytes.NewReader([]byte("x")), port.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := st.Delete(ctx, "locked/s2.acbk"); !errors.Is(err, port.ErrBlobLocked) {
		t.Fatalf("expected ErrBlobLocked, got %v", err)
	}

	// Old MinIO ignoring If-None-Match must fail Probe when ConditionalRequired.
	srv.mu.Lock()
	srv.ignoreIfNone = true
	srv.mu.Unlock()
	if _, err := st.Probe(ctx); !errors.Is(err, port.ErrBlobPrecondition) {
		t.Fatalf("expected probe failure when server ignores If-None-Match, got %v", err)
	}
}

func TestPutObjectWithObjectLockSendsContentMD5(t *testing.T) {
	var gotMD5, gotLockMode string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			gotMD5 = r.Header.Get("Content-MD5")
			gotLockMode = r.Header.Get("x-amz-object-lock-mode")
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("ETag", "\"etag1\"")
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	tg := dbackup.Target{
		Kind:              dbackup.TargetS3,
		ConfigJSON:        fmt.Sprintf(`{"endpoint":%q,"bucket":"testbucket","region":"us-east-1","prefix":"","addressing":"path"}`, srv.URL),
		NetworkScope:      dbackup.NetworkPrivateAllowed,
		ConditionalCreate: dbackup.ConditionalRequired,
		RetentionLockJSON: `{"mode":"s3_object_lock","lock_mode":"governance","days":7}`,
	}
	sec := []byte(`{"access_key_id":"AKIA","secret_access_key":"SECRET"}`)
	st, err := Open(tg, sec, clock.System{}, ids.Random{Clock: clock.System{}}, Options{AllowLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("locked-backup-payload")
	if _, err := st.PutStream(context.Background(), "snap.acbk", bytes.NewReader(payload), port.PutOptions{CreateOnly: true}); err != nil {
		t.Fatal(err)
	}
	sum := md5.Sum(payload)
	wantMD5 := base64.StdEncoding.EncodeToString(sum[:])
	if gotMD5 != wantMD5 {
		t.Fatalf("Content-MD5=%q want %q", gotMD5, wantMD5)
	}
	if gotLockMode != "GOVERNANCE" {
		t.Fatalf("lock mode=%q want GOVERNANCE", gotLockMode)
	}
}

func TestProbeOmitsIfNoneMatchWhenConditionalUnsupported(t *testing.T) {
	var putCount int
	var firstIfNone string
	var deletedKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPut:
			putCount++
			if putCount == 1 {
				firstIfNone = r.Header.Get("If-None-Match")
			}
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusOK)
		case http.MethodDelete:
			deletedKey = r.URL.Path
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	tg := dbackup.Target{
		Kind:              dbackup.TargetS3,
		ConfigJSON:        fmt.Sprintf(`{"endpoint":%q,"bucket":"testbucket","region":"us-east-1","prefix":"","addressing":"path"}`, srv.URL),
		NetworkScope:      dbackup.NetworkPrivateAllowed,
		ConditionalCreate: dbackup.ConditionalUnsupported,
		RetentionLockJSON: `{"mode":"none"}`,
	}
	sec := []byte(`{"access_key_id":"AKIA","secret_access_key":"SECRET"}`)
	st, err := Open(tg, sec, clock.System{}, ids.Random{Clock: clock.System{}}, Options{AllowLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := st.Probe(context.Background())
	if err != nil || !rep.Reachable {
		t.Fatalf("Probe failed: rep=%+v err=%v", rep, err)
	}
	if firstIfNone != "" {
		t.Fatalf("first probe PUT must omit If-None-Match when conditional_create=unsupported, got %q", firstIfNone)
	}
	if deletedKey == "" {
		t.Fatal("expected probe object to be cleaned up")
	}
}

func TestListReadErrorClassification(t *testing.T) {
	newStore := func(url string) *Store {
		t.Helper()
		tg := dbackup.Target{
			Kind:              dbackup.TargetS3,
			ConfigJSON:        fmt.Sprintf(`{"endpoint":%q,"bucket":"testbucket","region":"us-east-1","prefix":"","addressing":"path"}`, url),
			NetworkScope:      dbackup.NetworkPrivateAllowed,
			ConditionalCreate: dbackup.ConditionalUnsupported,
			RetentionLockJSON: `{"mode":"none"}`,
		}
		sec := []byte(`{"access_key_id":"AKIA","secret_access_key":"SECRET"}`)
		st, err := Open(tg, sec, clock.System{}, ids.Random{Clock: clock.System{}}, Options{AllowLoopback: true})
		if err != nil {
			t.Fatal(err)
		}
		return st
	}

	t.Run("List limit exceeded is permanent", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte("a"), 4*1024*1024+16))
		}))
		defer srv.Close()
		st := newStore(srv.URL)
		var gotErr error
		for _, err := range st.List(context.Background(), "") {
			if err != nil {
				gotErr = err
				break
			}
		}
		if !errors.Is(gotErr, port.ErrBlobPermanent) {
			t.Fatalf("expected ErrBlobPermanent on >4MiB list xml, got %v", gotErr)
		}
	})

	t.Run("List transient EOF is retryable", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Fatal("hijack unsupported")
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				t.Fatal(err)
			}
			_, _ = rw.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n<ListBucketResult>")
			_ = rw.Flush()
			_ = conn.Close()
		}))
		defer srv.Close()
		st := newStore(srv.URL)
		var gotErr error
		for _, err := range st.List(context.Background(), "") {
			if err != nil {
				gotErr = err
				break
			}
		}
		if gotErr == nil {
			t.Fatal("expected read error on truncated TCP response")
		}
		if errors.Is(gotErr, port.ErrBlobPermanent) {
			t.Fatalf("transient read error must NOT be ErrBlobPermanent, got %v", gotErr)
		}
	})

	t.Run("ListIncompleteUploads limit exceeded is permanent", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte("a"), 2*1024*1024+16))
		}))
		defer srv.Close()
		st := newStore(srv.URL)
		_, gotErr := st.ListIncompleteUploads(context.Background(), "")
		if !errors.Is(gotErr, port.ErrBlobPermanent) {
			t.Fatalf("expected ErrBlobPermanent on >2MiB uploads xml, got %v", gotErr)
		}
	})

	t.Run("ListIncompleteUploads transient EOF is retryable", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Fatal("hijack unsupported")
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				t.Fatal(err)
			}
			_, _ = rw.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n<ListMultipartUploadsResult>")
			_ = rw.Flush()
			_ = conn.Close()
		}))
		defer srv.Close()
		st := newStore(srv.URL)
		_, gotErr := st.ListIncompleteUploads(context.Background(), "")
		if gotErr == nil {
			t.Fatal("expected read error on truncated TCP response")
		}
		if errors.Is(gotErr, port.ErrBlobPermanent) {
			t.Fatalf("transient read error must NOT be ErrBlobPermanent, got %v", gotErr)
		}
	})
}

func TestS3ListIncompleteUploadsPagination(t *testing.T) {
	newStore := func(url string) *Store {
		t.Helper()
		tg := dbackup.Target{
			ID: "t-pg", Name: "pg", Kind: dbackup.TargetS3,
			ConfigJSON:        fmt.Sprintf(`{"endpoint":%q,"bucket":"b","region":"us-east-1","addressing":"path"}`, url),
			TransferMode:      dbackup.TransferHubRelay,
			NetworkScope:      dbackup.NetworkPublic,
			ConditionalCreate: dbackup.ConditionalRequired,
			RetentionLockJSON: `{"mode":"none"}`,
		}
		sec := []byte(`{"access_key_id":"AKIA","secret_access_key":"SECRET"}`)
		st, err := Open(tg, sec, clock.System{}, ids.Random{Clock: clock.System{}}, Options{AllowLoopback: true})
		if err != nil {
			t.Fatal(err)
		}
		return st
	}

	t.Run("multi-page follows key-marker and upload-id-marker", func(t *testing.T) {
		var calls int
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			q := r.URL.Query()
			switch calls {
			case 1:
				if q.Get("key-marker") != "" || q.Get("upload-id-marker") != "" {
					t.Errorf("page 1 unexpected markers: %v", q)
				}
				_, _ = w.Write([]byte(`<ListMultipartUploadsResult><IsTruncated>true</IsTruncated><NextKeyMarker>k1</NextKeyMarker><NextUploadIdMarker>u1</NextUploadIdMarker><Upload><Key>k1</Key><UploadId>u1</UploadId><Initiated>2026-01-01T00:00:00Z</Initiated></Upload></ListMultipartUploadsResult>`))
			case 2:
				if q.Get("key-marker") != "k1" || q.Get("upload-id-marker") != "u1" {
					t.Errorf("page 2 markers = (%q, %q), want (k1, u1)", q.Get("key-marker"), q.Get("upload-id-marker"))
				}
				_, _ = w.Write([]byte(`<ListMultipartUploadsResult><IsTruncated>false</IsTruncated><Upload><Key>k2</Key><UploadId>u2</UploadId><Initiated>2026-01-02T00:00:00Z</Initiated></Upload></ListMultipartUploadsResult>`))
			default:
				t.Errorf("unexpected extra page %d", calls)
			}
		}))
		defer srv.Close()
		st := newStore(srv.URL)
		got, err := st.ListIncompleteUploads(context.Background(), "k")
		if err != nil {
			t.Fatalf("ListIncompleteUploads: %v", err)
		}
		if len(got) != 2 || got[0].UploadID != "u1" || got[1].UploadID != "u2" || calls != 2 {
			t.Fatalf("got=%+v calls=%d, want 2 uploads in 2 calls", got, calls)
		}
	})

	t.Run("empty page returns nil slice without error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`<ListMultipartUploadsResult><IsTruncated>false</IsTruncated></ListMultipartUploadsResult>`))
		}))
		defer srv.Close()
		st := newStore(srv.URL)
		got, err := st.ListIncompleteUploads(context.Background(), "")
		if err != nil || len(got) != 0 {
			t.Fatalf("empty ListIncompleteUploads = (%+v, %v)", got, err)
		}
	})

	t.Run("stalled marker returns ErrBlobPermanent instead of looping", func(t *testing.T) {
		var calls int
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls++
			_, _ = w.Write([]byte(`<ListMultipartUploadsResult><IsTruncated>true</IsTruncated><NextKeyMarker>same</NextKeyMarker><NextUploadIdMarker>u-same</NextUploadIdMarker></ListMultipartUploadsResult>`))
		}))
		defer srv.Close()
		st := newStore(srv.URL)
		_, err := st.ListIncompleteUploads(context.Background(), "")
		if !errors.Is(err, port.ErrBlobPermanent) {
			t.Fatalf("expected ErrBlobPermanent on stalled marker, got %v", err)
		}
		if calls != 2 {
			t.Fatalf("expected stall detection on 2nd page, got %d calls", calls)
		}
	})
}

func TestS3CapabilitiesAndCreateOnlyFailClosed(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	baseTarget := dbackup.Target{
		ID:                "t-cap",
		Name:              "s3-cap",
		Kind:              dbackup.TargetS3,
		ConfigJSON:        fmt.Sprintf(`{"endpoint":%q,"region":"us-east-1","bucket":"b","addressing":"path"}`, srv.URL),
		TransferMode:      dbackup.TransferHubRelay,
		NetworkScope:      dbackup.NetworkPublic,
		RetentionLockJSON: `{"mode":"none"}`,
	}
	sec := []byte(`{"access_key_id":"ak","secret_access_key":"sk"}`)

	reqTarget := baseTarget
	reqTarget.ConditionalCreate = dbackup.ConditionalRequired
	reqStore, err := Open(reqTarget, sec, clock.System{}, ids.Random{}, Options{AllowLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	if !reqStore.Capabilities().AtomicCreateOnly {
		t.Fatal("ConditionalRequired S3 target must report AtomicCreateOnly=true")
	}

	unsupTarget := baseTarget
	unsupTarget.ConditionalCreate = dbackup.ConditionalUnsupported
	unsupStore, err := Open(unsupTarget, sec, clock.System{}, ids.Random{}, Options{AllowLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	if unsupStore.Capabilities().AtomicCreateOnly {
		t.Fatal("ConditionalUnsupported S3 target must report AtomicCreateOnly=false")
	}
	if _, err := unsupStore.PutStream(context.Background(), "k1", bytes.NewReader([]byte("data")), port.PutOptions{CreateOnly: true}); !errors.Is(err, port.ErrBlobPermanent) {
		t.Fatalf("PutStream(CreateOnly=true) on ConditionalUnsupported = %v, want ErrBlobPermanent", err)
	}
	if hits != 0 {
		t.Fatalf("rejected CreateOnly must fail closed before any HTTP request, got %d requests", hits)
	}
	if _, err := unsupStore.PutStream(context.Background(), "k1", bytes.NewReader([]byte("data")), port.PutOptions{CreateOnly: false}); err != nil {
		t.Fatalf("PutStream(CreateOnly=false) on ConditionalUnsupported failed: %v", err)
	}
	if hits != 1 {
		t.Fatalf("expected 1 HTTP PUT for CreateOnly=false, got %d", hits)
	}
}
