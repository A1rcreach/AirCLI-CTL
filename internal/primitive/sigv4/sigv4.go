// Package sigv4 implements AWS request signing using the standard library.
// It signs pre-hashed payloads or UNSIGNED-PAYLOAD without buffering request
// bodies and never reads the wall clock.
package sigv4

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

const (
	// UnsignedPayload signals an unsigned streaming payload.
	UnsignedPayload = "UNSIGNED-PAYLOAD"
	// EmptyPayloadSHA256 is the lowercase hex SHA-256 of an empty body.
	EmptyPayloadSHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

	algorithm      = "AWS4-HMAC-SHA256"
	terminator     = "aws4_request"
	amzDateFormat  = "20060102T150405Z"
	dateStampFmt   = "20060102"
	headerAmzDate  = "X-Amz-Date"
	headerAmzHash  = "X-Amz-Content-Sha256"
	headerAmzToken = "X-Amz-Security-Token"
)

// Credentials holds AWS-compatible access credentials.
type Credentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
}

// Sign signs req in place for region and service using payloadSHA256 (either
// UnsignedPayload or a 64-character lowercase hex SHA-256 digest) and now.
func Sign(req *http.Request, creds Credentials, region, service, payloadSHA256 string, now time.Time) error {
	if req == nil || req.URL == nil {
		return errors.New("sigv4: request and URL are required")
	}
	if creds.AccessKeyID == "" || creds.SecretAccessKey == "" {
		return errors.New("sigv4: access key and secret key are required")
	}
	if region == "" || service == "" {
		return errors.New("sigv4: region and service are required")
	}
	if !validPayloadHash(payloadSHA256) {
		return errors.New("sigv4: payload hash must be UNSIGNED-PAYLOAD or 64-char lowercase hex")
	}

	utc := now.UTC()
	amzDate := utc.Format(amzDateFormat)
	dateStamp := utc.Format(dateStampFmt)

	if req.Header == nil {
		req.Header = make(http.Header)
	}
	req.Header.Set(headerAmzDate, amzDate)
	req.Header.Set(headerAmzHash, payloadSHA256)
	if creds.SessionToken != "" {
		req.Header.Set(headerAmzToken, creds.SessionToken)
	}

	canonicalReq, signedHeaders := buildCanonicalRequest(req, service, payloadSHA256)
	scope := dateStamp + "/" + region + "/" + service + "/" + terminator
	reqHash := sha256Hex([]byte(canonicalReq))
	stringToSign := algorithm + "\n" + amzDate + "\n" + scope + "\n" + reqHash

	signingKey := deriveSigningKey(creds.SecretAccessKey, dateStamp, region, service)
	signature := hex.EncodeToString(hmacSHA256(signingKey, stringToSign))

	auth := fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		algorithm, creds.AccessKeyID, scope, signedHeaders, signature)
	req.Header.Set("Authorization", auth)
	return nil
}

func validPayloadHash(h string) bool {
	if h == UnsignedPayload {
		return true
	}
	if len(h) != 64 {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func buildCanonicalRequest(req *http.Request, service, payloadSHA256 string) (string, string) {
	method := req.Method
	if method == "" {
		method = http.MethodGet
	}

	rawPath := req.URL.EscapedPath()
	if rawPath == "" {
		rawPath = "/"
	}
	canonicalURI := canonicalizeURI(rawPath, service == "s3")
	canonicalQuery := canonicalizeQuery(req.URL.RawQuery)
	canonicalHeaders, signedHeaders := canonicalizeHeaders(req)

	var b strings.Builder
	b.WriteString(method)
	b.WriteByte('\n')
	b.WriteString(canonicalURI)
	b.WriteByte('\n')
	b.WriteString(canonicalQuery)
	b.WriteByte('\n')
	b.WriteString(canonicalHeaders)
	b.WriteByte('\n')
	b.WriteString(signedHeaders)
	b.WriteByte('\n')
	b.WriteString(payloadSHA256)
	return b.String(), signedHeaders
}

// canonicalizeURI encodes each path segment per AWS signing rules.
// S3 preserves the path verbatim (single-encoded); other AWS services
// normalize dot segments and double-encode each segment.
func canonicalizeURI(escapedPath string, isS3 bool) string {
	if escapedPath == "" {
		return "/"
	}
	decoded := percentDecodePath(escapedPath)
	if !isS3 {
		decoded = normalizePath(decoded)
	}
	parts := strings.Split(decoded, "/")
	for i, seg := range parts {
		enc := uriEncode(seg)
		if !isS3 {
			enc = uriEncode(enc)
		}
		parts[i] = enc
	}
	out := strings.Join(parts, "/")
	if !strings.HasPrefix(out, "/") {
		out = "/" + out
	}
	return out
}

func percentDecodePath(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := unhex(s[i+1])
			lo, ok2 := unhex(s[i+2])
			if ok1 && ok2 {
				b.WriteByte(hi<<4 | lo)
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func normalizePath(p string) string {
	if p == "" || p == "/" {
		return "/"
	}
	trailingSlash := strings.HasSuffix(p, "/")
	var stack []string
	for seg := range strings.SplitSeq(p, "/") {
		switch seg {
		case "", ".":
			continue
		case "..":
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		default:
			stack = append(stack, seg)
		}
	}
	out := "/" + strings.Join(stack, "/")
	if trailingSlash && out != "/" {
		out += "/"
	}
	return out
}

func canonicalizeQuery(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	type kv struct{ k, v string }
	var pairs []kv
	for part := range strings.SplitSeq(rawQuery, "&") {
		if part == "" {
			continue
		}
		var rawK, rawV string
		if eq := strings.IndexByte(part, '='); eq >= 0 {
			rawK, rawV = part[:eq], part[eq+1:]
		} else {
			rawK = part
		}
		pairs = append(pairs, kv{
			k: uriEncode(percentDecodeQuery(rawK)),
			v: uriEncode(percentDecodeQuery(rawV)),
		})
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	var b strings.Builder
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p.k)
		b.WriteByte('=')
		b.WriteString(p.v)
	}
	return b.String()
}

// percentDecodeQuery decodes application/x-www-form-urlencoded query parts
// (from url.Values.Encode, where '+' represents space) before canonicalizeQuery
// re-encodes them per RFC 3986 (spaces as %20). Invalid '%' sequences are kept
// verbatim rather than failing so signing matches the raw wire query.
func percentDecodeQuery(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '+':
			b.WriteByte(' ')
		case s[i] == '%' && i+2 < len(s):
			hi, ok1 := unhex(s[i+1])
			lo, ok2 := unhex(s[i+2])
			if ok1 && ok2 {
				b.WriteByte(hi<<4 | lo)
				i += 2
				continue
			}
			b.WriteByte(s[i])
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func canonicalizeHeaders(req *http.Request) (string, string) {
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	headers := make(map[string][]string, len(req.Header)+1)
	headers["host"] = []string{trimAndCollapse(host)}
	for k, vals := range req.Header {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "" || lk == "authorization" || lk == "host" {
			continue
		}
		cleaned := make([]string, len(vals))
		for i, v := range vals {
			cleaned[i] = trimAndCollapse(v)
		}
		headers[lk] = append(headers[lk], cleaned...)
	}

	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var ch strings.Builder
	for _, k := range keys {
		ch.WriteString(k)
		ch.WriteByte(':')
		ch.WriteString(strings.Join(headers[k], ","))
		ch.WriteByte('\n')
	}
	return ch.String(), strings.Join(keys, ";")
}

func trimAndCollapse(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	b.Grow(len(s))
	inSpace := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ' ' || c == '\t' {
			if !inSpace {
				b.WriteByte(' ')
				inSpace = true
			}
			continue
		}
		inSpace = false
		b.WriteByte(c)
	}
	return b.String()
}

// uriEncode implements RFC 3986 unreserved percent-encoding with uppercase hex.
func uriEncode(s string) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isUnreserved(c) {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&0x0f])
		}
	}
	return b.String()
}

func isUnreserved(c byte) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '-' || c == '_' || c == '.' || c == '~'
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

func deriveSigningKey(secret, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secret), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	return hmacSHA256(kService, terminator)
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
