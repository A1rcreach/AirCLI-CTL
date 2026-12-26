package bounded

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestReadAllBoundaries(t *testing.T) {
	const max = 5
	// max - 1
	got, err := ReadAll(bytes.NewReader([]byte("abcd")), max)
	if err != nil || string(got) != "abcd" {
		t.Fatalf("max-1: got=%q err=%v", got, err)
	}
	// max
	got, err = ReadAll(bytes.NewReader([]byte("hello")), max)
	if err != nil || string(got) != "hello" {
		t.Fatalf("max: got=%q err=%v", got, err)
	}
	// max + 1
	got, err = ReadAll(bytes.NewReader([]byte("hello!")), max)
	if !errors.Is(err, ErrLimitExceeded) || got != nil {
		t.Fatalf("max+1: got=%q err=%v", got, err)
	}
	// zero and negative
	got, err = ReadAll(bytes.NewReader(nil), 0)
	if err != nil || len(got) != 0 {
		t.Fatalf("zero limit empty: got=%q err=%v", got, err)
	}
	if _, err = ReadAll(bytes.NewReader([]byte("x")), 0); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("zero limit non-empty: err=%v", err)
	}
	if _, err = ReadAll(bytes.NewReader(nil), -1); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("negative limit: err=%v", err)
	}
}

func TestCopyBoundaries(t *testing.T) {
	const max = 5
	var dst bytes.Buffer
	// max - 1
	n, err := Copy(&dst, bytes.NewReader([]byte("abcd")), max)
	if err != nil || n != 4 || dst.String() != "abcd" {
		t.Fatalf("max-1 copy: n=%d dst=%q err=%v", n, dst.String(), err)
	}
	// max
	dst.Reset()
	n, err = Copy(&dst, bytes.NewReader([]byte("abcde")), max)
	if err != nil || n != 5 || dst.String() != "abcde" {
		t.Fatalf("max copy: n=%d dst=%q err=%v", n, dst.String(), err)
	}
	// max + 1
	dst.Reset()
	n, err = Copy(&dst, bytes.NewReader([]byte("abcdef")), max)
	if !errors.Is(err, ErrLimitExceeded) || n != 5 || dst.String() != "abcde" {
		t.Fatalf("max+1 copy: n=%d dst=%q err=%v", n, dst.String(), err)
	}
}

func TestReaderBoundariesAndJSONStream(t *testing.T) {
	const max = 5
	// max - 1
	b, err := io.ReadAll(NewReader(bytes.NewReader([]byte("1234")), max))
	if err != nil || string(b) != "1234" {
		t.Fatalf("max-1 reader: b=%q err=%v", b, err)
	}
	// max
	b, err = io.ReadAll(NewReader(bytes.NewReader([]byte("12345")), max))
	if err != nil || string(b) != "12345" {
		t.Fatalf("max reader: b=%q err=%v", b, err)
	}
	// max + 1
	_, err = io.ReadAll(NewReader(bytes.NewReader([]byte("123456")), max))
	if !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("max+1 reader: err=%v", err)
	}

	// Streaming json.Decoder MUST see ErrLimitExceeded rather than clean io.EOF when bounded stream overflows.
	stream := strings.Repeat(`{"status":"downloading"}`+"\n", 10)
	dec := json.NewDecoder(NewReader(strings.NewReader(stream), int64(len(stream))-1))
	var sawLimit bool
	for {
		var msg map[string]string
		err := dec.Decode(&msg)
		if errors.Is(err, ErrLimitExceeded) {
			sawLimit = true
			break
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("unexpected decode err: %v", err)
		}
	}
	if !sawLimit {
		t.Fatal("expected ErrLimitExceeded from json.Decoder over bounded.Reader, got silent EOF")
	}
}
