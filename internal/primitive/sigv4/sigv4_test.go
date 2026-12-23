package sigv4

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Official AWS S3 documentation test vectors (GET Object, PUT Object,
// GET Bucket Lifecycle, GET Bucket List Objects).
func TestSignOfficialAWSS3Vectors(t *testing.T) {
	creds := Credentials{
		AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
		SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
	}
	ts := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)

	t.Run("GET object with Range header", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, "https://examplebucket.s3.amazonaws.com/test.txt", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Range", "bytes=0-9")
		if err := Sign(req, creds, "us-east-1", "s3", EmptyPayloadSHA256, ts); err != nil {
			t.Fatal(err)
		}
		want := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
		if got := req.Header.Get("Authorization"); got != want {
			t.Fatalf("Authorization mismatch:\n got: %s\nwant: %s", got, want)
		}
	})

	t.Run("PUT object with payload digest and storage class", func(t *testing.T) {
		body := "Welcome to Amazon S3."
		sum := sha256.Sum256([]byte(body))
		payloadHash := hex.EncodeToString(sum[:])

		req, err := http.NewRequest(http.MethodPut, "https://examplebucket.s3.amazonaws.com/test$file.text", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Date", "Fri, 24 May 2013 00:00:00 GMT")
		req.Header.Set("X-Amz-Storage-Class", "REDUCED_REDUNDANCY")
		if err := Sign(req, creds, "us-east-1", "s3", payloadHash, ts); err != nil {
			t.Fatal(err)
		}
		want := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class, Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"
		if got := req.Header.Get("Authorization"); got != want {
			t.Fatalf("Authorization mismatch:\n got: %s\nwant: %s", got, want)
		}
	})

	t.Run("GET bucket lifecycle with empty query value", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, "https://examplebucket.s3.amazonaws.com/?lifecycle", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := Sign(req, creds, "us-east-1", "s3", EmptyPayloadSHA256, ts); err != nil {
			t.Fatal(err)
		}
		want := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"
		if got := req.Header.Get("Authorization"); got != want {
			t.Fatalf("Authorization mismatch:\n got: %s\nwant: %s", got, want)
		}
	})

	t.Run("GET list objects with unsorted query parameters", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, "https://examplebucket.s3.amazonaws.com/?prefix=J&max-keys=2", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := Sign(req, creds, "us-east-1", "s3", EmptyPayloadSHA256, ts); err != nil {
			t.Fatal(err)
		}
		want := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"
		if got := req.Header.Get("Authorization"); got != want {
			t.Fatalf("Authorization mismatch:\n got: %s\nwant: %s", got, want)
		}
	})
}

func TestCanonicalizationDetails(t *testing.T) {
	creds := Credentials{
		AccessKeyID:     "AKIAEXAMPLE",
		SecretAccessKey: "SECRETEXAMPLE",
		SessionToken:    "tok-123",
	}
	ts := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

	req, err := http.NewRequest(http.MethodPost, "https://s3.example.com/a//b%20c/file+name?b=2&a=hello%20world&a=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Add("X-Custom", "  one   two\tthree  ")
	req.Header.Add("X-Custom", "four")
	if err := Sign(req, creds, "auto", "s3", UnsignedPayload, ts); err != nil {
		t.Fatal(err)
	}

	if got := req.Header.Get(headerAmzHash); got != UnsignedPayload {
		t.Fatalf("hash header = %q, want %q", got, UnsignedPayload)
	}
	if got := req.Header.Get(headerAmzToken); got != "tok-123" {
		t.Fatalf("session token header = %q", got)
	}
	auth := req.Header.Get("Authorization")
	if !strings.Contains(auth, "SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token;x-custom") {
		t.Fatalf("unexpected SignedHeaders in %s", auth)
	}

	canonReq, _ := buildCanonicalRequest(req, "s3", UnsignedPayload)
	if !strings.Contains(canonReq, "/a//b%20c/file%2Bname\n") {
		t.Fatalf("S3 URI should preserve double slash and encode space/plus:\n%s", canonReq)
	}
	if !strings.Contains(canonReq, "\na=1&a=hello%20world&b=2\n") {
		t.Fatalf("query should be sorted by key then value:\n%s", canonReq)
	}
	if !strings.Contains(canonReq, "x-custom:one two three,four\n") {
		t.Fatalf("duplicate headers should be trimmed, collapsed, comma-joined:\n%s", canonReq)
	}
}

func TestSignValidation(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "https://example.com/", nil)
	creds := Credentials{AccessKeyID: "k", SecretAccessKey: "s"}
	ts := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	if err := Sign(nil, creds, "us-east-1", "s3", EmptyPayloadSHA256, ts); err == nil {
		t.Fatal("expected error for nil request")
	}
	if err := Sign(req, Credentials{}, "us-east-1", "s3", EmptyPayloadSHA256, ts); err == nil {
		t.Fatal("expected error for empty creds")
	}
	if err := Sign(req, creds, "", "s3", EmptyPayloadSHA256, ts); err == nil {
		t.Fatal("expected error for empty region")
	}
	if err := Sign(req, creds, "us-east-1", "s3", "NOT-HEX", ts); err == nil {
		t.Fatal("expected error for invalid payload hash")
	}
}
