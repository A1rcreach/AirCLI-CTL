// Package s3 implements port.BlobStore over S3-compatible object storage
// (AWS S3, Cloudflare R2, MinIO) using internal/primitive/sigv4 and netguard.
package s3

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"iter"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/bounded"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/netguard"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sigv4"
)

const (
	defaultPartSize = 8 * 1024 * 1024 // 8 MiB
	maxPartRetries  = 3
)

// Options tunes S3 client construction.
type Options struct {
	AllowLoopback bool // test-only
	PartSize      int  // test override; <= 0 uses 8 MiB
}

// Store is an S3-compatible BlobStore.
type Store struct {
	cfg      dbackup.S3Config
	creds    sigv4.Credentials
	cond     dbackup.ConditionalCreate
	lockCfg  dbackup.RetentionLockConfig
	client   *http.Client
	clk      clock.Clock
	ids      ids.IDs
	partSize int
}

var _ port.BlobStore = (*Store)(nil)

// Open constructs an S3 BlobStore for target and its decrypted secret JSON.
func Open(target dbackup.Target, secret []byte, clk clock.Clock, idGen ids.IDs, opts Options) (*Store, error) {
	cfg, err := dbackup.ParseS3Config(target.ConfigJSON)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", port.ErrBlobPermanent, err)
	}
	sec, err := dbackup.ParseS3Secret(secret)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", port.ErrBlobPermanent, err)
	}
	lockCfg, err := dbackup.ParseRetentionLock(target.RetentionLockJSON, dbackup.TargetS3)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", port.ErrBlobPermanent, err)
	}
	guard := netguard.New(netguard.Config{
		AllowPrivate:  target.NetworkScope == dbackup.NetworkPrivateAllowed,
		AllowLoopback: opts.AllowLoopback,
		StreamBody:    true,
	})
	partSize := opts.PartSize
	if partSize <= 0 {
		partSize = defaultPartSize
	}
	return &Store{
		cfg: cfg,
		creds: sigv4.Credentials{
			AccessKeyID:     sec.AccessKeyID,
			SecretAccessKey: sec.SecretAccessKey,
			SessionToken:    sec.SessionToken,
		},
		cond:     target.ConditionalCreate,
		lockCfg:  lockCfg,
		client:   guard.HTTPClient(),
		clk:      clk,
		ids:      idGen,
		partSize: partSize,
	}, nil
}

func (s *Store) objectURL(key string, query url.Values) (string, error) {
	base, err := url.Parse(strings.TrimRight(s.cfg.Endpoint, "/"))
	if err != nil {
		return "", fmt.Errorf("%w: invalid endpoint: %v", port.ErrBlobPermanent, err)
	}
	escapedKey := escapeS3Key(key)
	if s.cfg.Addressing == "virtual" {
		base.Host = s.cfg.Bucket + "." + base.Host
		if escapedKey != "" {
			base.RawPath = "/" + escapedKey
			base.Path = "/" + key
		} else {
			base.Path = "/"
		}
	} else {
		if escapedKey != "" {
			base.RawPath = "/" + url.PathEscape(s.cfg.Bucket) + "/" + escapedKey
			base.Path = "/" + s.cfg.Bucket + "/" + key
		} else {
			base.RawPath = "/" + url.PathEscape(s.cfg.Bucket)
			base.Path = "/" + s.cfg.Bucket
		}
	}
	if len(query) > 0 {
		base.RawQuery = query.Encode()
	}
	return base.String(), nil
}

// escapeS3Key percent-encodes each path segment individually while keeping
// '/' delimiters intact; objectURL stores this in base.RawPath so sigv4.Sign
// hashes the exact wire path without double-encoding or collapsing slashes.
func escapeS3Key(key string) string {
	if key == "" {
		return ""
	}
	segs := strings.Split(key, "/")
	for i, seg := range segs {
		segs[i] = url.PathEscape(seg)
	}
	return strings.Join(segs, "/")
}

func (s *Store) doSigned(ctx context.Context, method, key string, query url.Values, body []byte, extraHeaders map[string]string) (*http.Response, error) {
	u, err := s.objectURL(key, query)
	if err != nil {
		return nil, err
	}
	// body is an immutable in-memory slice hashed directly before creating a
	// fresh bytes.Reader, so the signed x-amz-content-sha256 always matches the
	// exact bytes transmitted on the wire.
	var reader io.Reader
	hash := sigv4.EmptyPayloadSHA256
	if len(body) > 0 {
		reader = bytes.NewReader(body)
		sum := sha256.Sum256(body)
		hash = hex.EncodeToString(sum[:])
	}
	req, err := http.NewRequestWithContext(ctx, method, u, reader)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", port.ErrBlobPermanent, err)
	}
	if len(body) > 0 {
		req.ContentLength = int64(len(body))
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	if err := sigv4.Sign(req, s.creds, s.cfg.Region, "s3", hash, s.clk.Now().UTC()); err != nil {
		return nil, fmt.Errorf("%w: sign: %v", port.ErrBlobPermanent, err)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		if errors.Is(err, netguard.ErrBlockedAddress) || errors.Is(err, netguard.ErrBlockedHost) {
			return nil, fmt.Errorf("%w: %v", port.ErrBlobPermanent, err)
		}
		return nil, fmt.Errorf("%w: %v", port.ErrBlobTransient, err)
	}
	return resp, nil
}

type s3ErrorXML struct {
	Code    string `xml:"Code"`
	Message string `xml:"Message"`
}

func classifyHTTPError(status int, body []byte, isDelete bool) error {
	var xe s3ErrorXML
	_ = xml.Unmarshal(body, &xe)
	code := xe.Code
	msg := xe.Message
	if msg == "" {
		msg = strings.TrimSpace(string(body))
	}
	switch {
	case status == http.StatusPreconditionFailed:
		return fmt.Errorf("%w: s3 412 %s %s", port.ErrBlobPrecondition, code, msg)
	case code == "ObjectLockedByBucketPolicy" || (isDelete && status == http.StatusForbidden && (strings.Contains(code, "AccessDenied") || strings.Contains(msg, "locked") || strings.Contains(msg, "Retention"))):
		return fmt.Errorf("%w: s3 %d %s %s", port.ErrBlobLocked, status, code, msg)
	case status == http.StatusConflict || status == http.StatusTooManyRequests || status >= 500:
		return fmt.Errorf("%w: s3 %d %s %s", port.ErrBlobTransient, status, code, msg)
	default:
		return fmt.Errorf("%w: s3 %d %s %s", port.ErrBlobPermanent, status, code, msg)
	}
}

func (s *Store) lockHeaders(opts port.PutOptions) map[string]string {
	hdrs := map[string]string{}
	if s.lockCfg.Mode == "s3_object_lock" {
		mode := strings.ToUpper(s.lockCfg.LockMode)
		until := s.clk.Now().UTC().Add(time.Duration(s.lockCfg.Days) * 24 * time.Hour).Format(time.RFC3339)
		if opts.Retention != nil {
			mode = strings.ToUpper(opts.Retention.Mode)
			until = opts.Retention.RetainUntil.UTC().Format(time.RFC3339)
		}
		hdrs["x-amz-object-lock-mode"] = mode
		hdrs["x-amz-object-lock-retain-until-date"] = until
	}
	return hdrs
}

func (s *Store) PutStream(ctx context.Context, key string, r io.Reader, opts port.PutOptions) (port.ObjectMeta, error) {
	if opts.CreateOnly && s.cond == dbackup.ConditionalUnsupported {
		if _, found, err := s.Head(ctx, key); err != nil {
			return port.ObjectMeta{}, err
		} else if found {
			return port.ObjectMeta{}, fmt.Errorf("%w: object %q already exists", port.ErrBlobPrecondition, key)
		}
	}

	firstBuf := make([]byte, s.partSize)
	n, readErr := io.ReadFull(r, firstBuf)
	if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
		return port.ObjectMeta{}, fmt.Errorf("%w: read stream: %v", port.ErrBlobTransient, readErr)
	}
	firstBuf = firstBuf[:n]

	// Fits in a single PutObject.
	if errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF) {
		hdrs := s.lockHeaders(opts)
		if s.lockCfg.Mode == "s3_object_lock" {
			md5Sum := md5.Sum(firstBuf)
			hdrs["Content-MD5"] = base64.StdEncoding.EncodeToString(md5Sum[:])
		}
		if opts.CreateOnly && s.cond == dbackup.ConditionalRequired {
			hdrs["If-None-Match"] = "*"
		}
		resp, err := s.doSigned(ctx, http.MethodPut, key, nil, firstBuf, hdrs)
		if err != nil {
			return port.ObjectMeta{}, err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return port.ObjectMeta{}, classifyHTTPError(resp.StatusCode, body, false)
		}
		sum := sha256.Sum256(firstBuf)
		return port.ObjectMeta{
			Key:    key,
			Size:   int64(len(firstBuf)),
			SHA256: hex.EncodeToString(sum[:]),
			ETag:   strings.Trim(resp.Header.Get("ETag"), "\""),
		}, nil
	}

	// Multipart upload.
	return s.putMultipart(ctx, key, firstBuf, r, opts)
}

type initiateMultipartResult struct {
	UploadID string `xml:"UploadId"`
}

type completedPart struct {
	PartNumber int    `xml:"PartNumber"`
	ETag       string `xml:"ETag"`
}

type completeMultipartUpload struct {
	XMLName xml.Name        `xml:"CompleteMultipartUpload"`
	Parts   []completedPart `xml:"Part"`
}

func (s *Store) putMultipart(ctx context.Context, key string, firstBuf []byte, r io.Reader, opts port.PutOptions) (port.ObjectMeta, error) {
	initQ := url.Values{"uploads": {""}}
	resp, err := s.doSigned(ctx, http.MethodPost, key, initQ, nil, s.lockHeaders(opts))
	if err != nil {
		return port.ObjectMeta{}, err
	}
	initBody, _ := io.ReadAll(io.LimitReader(resp.Body, 16384))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return port.ObjectMeta{}, classifyHTTPError(resp.StatusCode, initBody, false)
	}
	var initRes initiateMultipartResult
	if err := xml.Unmarshal(initBody, &initRes); err != nil || initRes.UploadID == "" {
		return port.ObjectMeta{}, fmt.Errorf("%w: invalid CreateMultipartUpload response", port.ErrBlobPermanent)
	}
	uploadID := initRes.UploadID

	aborted := false
	abort := func() {
		if aborted {
			return
		}
		aborted = true
		abortCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_ = s.AbortUpload(abortCtx, port.IncompleteUpload{Key: key, UploadID: uploadID})
	}

	var parts []completedPart
	var totalBytes int64
	fullHash := sha256.New()

	uploadOne := func(partNum int, data []byte) error {
		pq := url.Values{"partNumber": {strconv.Itoa(partNum)}, "uploadId": {uploadID}}
		var lastErr error
		for attempt := 0; attempt < maxPartRetries; attempt++ {
			pr, err := s.doSigned(ctx, http.MethodPut, key, pq, data, nil)
			if err != nil {
				lastErr = err
				if !errors.Is(err, port.ErrBlobTransient) {
					return err
				}
				continue
			}
			pb, _ := io.ReadAll(io.LimitReader(pr.Body, 8192))
			_ = pr.Body.Close()
			if pr.StatusCode >= 200 && pr.StatusCode < 300 {
				parts = append(parts, completedPart{PartNumber: partNum, ETag: pr.Header.Get("ETag")})
				totalBytes += int64(len(data))
				fullHash.Write(data)
				return nil
			}
			lastErr = classifyHTTPError(pr.StatusCode, pb, false)
			if !errors.Is(lastErr, port.ErrBlobTransient) {
				return lastErr
			}
		}
		return lastErr
	}

	partNum := 1
	if err := uploadOne(partNum, firstBuf); err != nil {
		abort()
		return port.ObjectMeta{}, err
	}

	buf := make([]byte, s.partSize)
	for {
		n, rerr := io.ReadFull(r, buf)
		if n > 0 {
			partNum++
			if err := uploadOne(partNum, buf[:n]); err != nil {
				abort()
				return port.ObjectMeta{}, err
			}
		}
		if errors.Is(rerr, io.EOF) || errors.Is(rerr, io.ErrUnexpectedEOF) {
			break
		}
		if rerr != nil {
			abort()
			return port.ObjectMeta{}, fmt.Errorf("%w: read stream: %v", port.ErrBlobTransient, rerr)
		}
	}

	xmlBytes, err := xml.Marshal(completeMultipartUpload{Parts: parts})
	if err != nil {
		abort()
		return port.ObjectMeta{}, err
	}
	compHdrs := map[string]string{"Content-Type": "application/xml"}
	if opts.CreateOnly && s.cond == dbackup.ConditionalRequired {
		compHdrs["If-None-Match"] = "*"
	}
	compQ := url.Values{"uploadId": {uploadID}}
	cr, err := s.doSigned(ctx, http.MethodPost, key, compQ, xmlBytes, compHdrs)
	if err != nil {
		abort()
		return port.ObjectMeta{}, err
	}
	cb, _ := io.ReadAll(io.LimitReader(cr.Body, 16384))
	_ = cr.Body.Close()
	if cr.StatusCode < 200 || cr.StatusCode >= 300 {
		abort()
		return port.ObjectMeta{}, classifyHTTPError(cr.StatusCode, cb, false)
	}

	return port.ObjectMeta{
		Key:    key,
		Size:   totalBytes,
		SHA256: hex.EncodeToString(fullHash.Sum(nil)),
	}, nil
}

func (s *Store) GetStream(ctx context.Context, key string) (io.ReadCloser, port.ObjectMeta, error) {
	resp, err := s.doSigned(ctx, http.MethodGet, key, nil, nil, nil)
	if err != nil {
		return nil, port.ObjectMeta{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		_ = resp.Body.Close()
		return nil, port.ObjectMeta{}, classifyHTTPError(resp.StatusCode, body, false)
	}
	return resp.Body, port.ObjectMeta{
		Key:  key,
		Size: resp.ContentLength,
		ETag: strings.Trim(resp.Header.Get("ETag"), "\""),
	}, nil
}

func (s *Store) Head(ctx context.Context, key string) (port.ObjectMeta, bool, error) {
	resp, err := s.doSigned(ctx, http.MethodHead, key, nil, nil, nil)
	if err != nil {
		return port.ObjectMeta{}, false, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return port.ObjectMeta{}, false, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return port.ObjectMeta{}, false, classifyHTTPError(resp.StatusCode, nil, false)
	}
	var mtime int64
	if lm := resp.Header.Get("Last-Modified"); lm != "" {
		if t, err := http.ParseTime(lm); err == nil {
			mtime = t.Unix()
		}
	}
	return port.ObjectMeta{
		Key:          key,
		Size:         resp.ContentLength,
		ETag:         strings.Trim(resp.Header.Get("ETag"), "\""),
		LastModified: mtime,
	}, true, nil
}

type listBucketResult struct {
	IsTruncated           bool   `xml:"IsTruncated"`
	NextContinuationToken string `xml:"NextContinuationToken"`
	Contents              []struct {
		Key          string `xml:"Key"`
		Size         int64  `xml:"Size"`
		ETag         string `xml:"ETag"`
		LastModified string `xml:"LastModified"`
	} `xml:"Contents"`
}

func (s *Store) List(ctx context.Context, prefix string) iter.Seq2[port.ObjectMeta, error] {
	return func(yield func(port.ObjectMeta, error) bool) {
		token := ""
		for {
			q := url.Values{"list-type": {"2"}}
			if prefix != "" {
				q.Set("prefix", prefix)
			}
			if token != "" {
				q.Set("continuation-token", token)
			}
			resp, err := s.doSigned(ctx, http.MethodGet, "", q, nil, nil)
			if err != nil {
				yield(port.ObjectMeta{}, err)
				return
			}
			body, rerr := bounded.ReadAll(resp.Body, 4*1024*1024)
			_ = resp.Body.Close()
			if rerr != nil {
				if errors.Is(rerr, bounded.ErrLimitExceeded) {
					yield(port.ObjectMeta{}, fmt.Errorf("%w: read list xml: %w", port.ErrBlobPermanent, rerr))
				} else {
					yield(port.ObjectMeta{}, fmt.Errorf("read list xml: %w", rerr))
				}
				return
			}
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				yield(port.ObjectMeta{}, classifyHTTPError(resp.StatusCode, body, false))
				return
			}
			var lr listBucketResult
			if err := xml.Unmarshal(body, &lr); err != nil {
				yield(port.ObjectMeta{}, fmt.Errorf("%w: parse list xml: %v", port.ErrBlobPermanent, err))
				return
			}
			for _, obj := range lr.Contents {
				var mtime int64
				if t, err := time.Parse(time.RFC3339, obj.LastModified); err == nil {
					mtime = t.Unix()
				}
				if !yield(port.ObjectMeta{
					Key:          obj.Key,
					Size:         obj.Size,
					ETag:         strings.Trim(obj.ETag, "\""),
					LastModified: mtime,
				}, nil) {
					return
				}
			}
			if !lr.IsTruncated || lr.NextContinuationToken == "" {
				return
			}
			token = lr.NextContinuationToken
		}
	}
}

func (s *Store) Delete(ctx context.Context, key string) error {
	resp, err := s.doSigned(ctx, http.MethodDelete, key, nil, nil, nil)
	if err != nil {
		return err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || (resp.StatusCode >= 200 && resp.StatusCode < 300) {
		return nil
	}
	return classifyHTTPError(resp.StatusCode, body, true)
}

type listMultipartUploadsResult struct {
	IsTruncated        bool   `xml:"IsTruncated"`
	NextKeyMarker      string `xml:"NextKeyMarker"`
	NextUploadIDMarker string `xml:"NextUploadIdMarker"`
	Uploads            []struct {
		Key       string `xml:"Key"`
		UploadID  string `xml:"UploadId"`
		Initiated string `xml:"Initiated"`
	} `xml:"Upload"`
}

const maxListIncompleteUploadPages = 10000

func (s *Store) ListIncompleteUploads(ctx context.Context, prefix string) ([]port.IncompleteUpload, error) {
	var out []port.IncompleteUpload
	var keyMarker, uploadIDMarker string
	for page := 0; ; page++ {
		if page >= maxListIncompleteUploadPages {
			return nil, fmt.Errorf("%w: s3 list uploads exceeded %d pages", port.ErrBlobPermanent, maxListIncompleteUploadPages)
		}
		q := url.Values{"uploads": {""}}
		if prefix != "" {
			q.Set("prefix", prefix)
		}
		if keyMarker != "" {
			q.Set("key-marker", keyMarker)
		}
		if uploadIDMarker != "" {
			q.Set("upload-id-marker", uploadIDMarker)
		}
		resp, err := s.doSigned(ctx, http.MethodGet, "", q, nil, nil)
		if err != nil {
			return nil, err
		}
		body, rerr := bounded.ReadAll(resp.Body, 2*1024*1024)
		_ = resp.Body.Close()
		if rerr != nil {
			if errors.Is(rerr, bounded.ErrLimitExceeded) {
				return nil, fmt.Errorf("%w: read uploads xml: %w", port.ErrBlobPermanent, rerr)
			}
			return nil, fmt.Errorf("read uploads xml: %w", rerr)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, classifyHTTPError(resp.StatusCode, body, false)
		}
		var res listMultipartUploadsResult
		if err := xml.Unmarshal(body, &res); err != nil {
			return nil, fmt.Errorf("%w: parse uploads xml: %v", port.ErrBlobPermanent, err)
		}
		for _, u := range res.Uploads {
			t, _ := time.Parse(time.RFC3339, u.Initiated)
			out = append(out, port.IncompleteUpload{
				Key:         u.Key,
				UploadID:    u.UploadID,
				InitiatedAt: t,
			})
		}
		if !res.IsTruncated {
			return out, nil
		}
		nextKey, nextUpload := res.NextKeyMarker, res.NextUploadIDMarker
		if (nextKey == "" && nextUpload == "") || (nextKey == keyMarker && nextUpload == uploadIDMarker) {
			return nil, fmt.Errorf("%w: s3 list uploads pagination stalled at marker (%q, %q)", port.ErrBlobPermanent, nextKey, nextUpload)
		}
		keyMarker, uploadIDMarker = nextKey, nextUpload
	}
}

func (s *Store) AbortUpload(ctx context.Context, u port.IncompleteUpload) error {
	q := url.Values{"uploadId": {u.UploadID}}
	resp, err := s.doSigned(ctx, http.MethodDelete, u.Key, q, nil, nil)
	if err != nil {
		return err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || (resp.StatusCode >= 200 && resp.StatusCode < 300) {
		return nil
	}
	return classifyHTTPError(resp.StatusCode, body, false)
}

// Capabilities reports S3's protocol-level guarantees (If-None-Match: *).
func (s *Store) Capabilities() port.BlobCapabilities {
	return port.BlobCapabilities{AtomicCreateOnly: true}
}

func (s *Store) Probe(ctx context.Context) (port.ProbeReport, error) {
	probeKey := ".probe/" + s.ids.Token()[:16]
	if s.cfg.Prefix != "" {
		probeKey = s.cfg.Prefix + "/" + probeKey
	}
	// First write (omit If-None-Match when target declared conditional_create=unsupported).
	var firstHdrs map[string]string
	if s.cond != dbackup.ConditionalUnsupported {
		firstHdrs = map[string]string{"If-None-Match": "*"}
	}
	resp, err := s.doSigned(ctx, http.MethodPut, probeKey, nil, []byte("probe-1"), firstHdrs)
	if err != nil {
		return port.ProbeReport{Reachable: false, Detail: err.Error()}, err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		err = classifyHTTPError(resp.StatusCode, body, false)
		return port.ProbeReport{Reachable: false, Detail: err.Error()}, err
	}
	defer func() { _ = s.Delete(ctx, probeKey) }()

	// Second write with If-None-Match: * must return 412 if conditional create is supported.
	resp2, err := s.doSigned(ctx, http.MethodPut, probeKey, nil, []byte("probe-2"), map[string]string{"If-None-Match": "*"})
	if err != nil {
		return port.ProbeReport{Reachable: true, Detail: err.Error()}, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp2.Body, 4096))
	_ = resp2.Body.Close()
	condSupported := resp2.StatusCode == http.StatusPreconditionFailed

	rep := port.ProbeReport{
		Reachable:                  true,
		ConditionalCreateSupported: condSupported,
		ObjectLockSupported:        s.lockCfg.Mode == "s3_object_lock",
		Detail:                     "s3 target reachable",
	}
	if s.cond == dbackup.ConditionalRequired && !condSupported {
		rep.Detail = "target declared conditional_create=required but ignored If-None-Match"
		return rep, fmt.Errorf("%w: %s", port.ErrBlobPrecondition, rep.Detail)
	}
	return rep, nil
}
