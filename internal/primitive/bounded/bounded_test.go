package bounded

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestReadAll(t *testing.T) {
	got, err := ReadAll(bytes.NewReader([]byte("hello")), 5)
	if err != nil || string(got) != "hello" {
		t.Fatalf("exact limit: got=%q err=%v", got, err)
	}
	got, err = ReadAll(bytes.NewReader([]byte("hello!")), 5)
	if !errors.Is(err, ErrLimitExceeded) || got != nil {
		t.Fatalf("over limit: got=%q err=%v", got, err)
	}
	got, err = ReadAll(bytes.NewReader(nil), 0)
	if err != nil || len(got) != 0 {
		t.Fatalf("zero limit empty: got=%q err=%v", got, err)
	}
	_, err = ReadAll(bytes.NewReader([]byte("x")), 0)
	if !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("zero limit non-empty: err=%v", err)
	}
}

func TestCopy(t *testing.T) {
	var dst bytes.Buffer
	n, err := Copy(&dst, bytes.NewReader([]byte("abcde")), 5)
	if err != nil || n != 5 || dst.String() != "abcde" {
		t.Fatalf("exact copy: n=%d dst=%q err=%v", n, dst.String(), err)
	}
	dst.Reset()
	n, err = Copy(&dst, bytes.NewReader([]byte("abcdef")), 5)
	if !errors.Is(err, ErrLimitExceeded) || n != 5 || dst.String() != "abcde" {
		t.Fatalf("over copy: n=%d dst=%q err=%v", n, dst.String(), err)
	}
}

func TestReader(t *testing.T) {
	r := NewReader(bytes.NewReader([]byte("12345")), 5)
	b, err := io.ReadAll(r)
	if err != nil || string(b) != "12345" {
		t.Fatalf("exact reader: b=%q err=%v", b, err)
	}
	r = NewReader(bytes.NewReader([]byte("123456")), 5)
	_, err = io.ReadAll(r)
	if !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("over reader: err=%v", err)
	}
}
