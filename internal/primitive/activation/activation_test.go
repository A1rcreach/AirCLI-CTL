package activation

import (
	"os"
	"strconv"
	"testing"
)

func set(t *testing.T, pid, n, names string) {
	t.Setenv("LISTEN_PID", pid)
	t.Setenv("LISTEN_FDS", n)
	t.Setenv("LISTEN_FDNAMES", names)
}

func TestSocketsRefusesAnotherProcess(t *testing.T) {
	set(t, "1", "1", "")
	if _, err := Sockets(); err == nil {
		t.Fatal("LISTEN_PID of another process accepted")
	}
	if os.Getenv("LISTEN_PID") != "" || os.Getenv("LISTEN_FDS") != "" || os.Getenv("LISTEN_FDNAMES") != "" {
		t.Fatal("variables not cleared")
	}
}

func TestSocketsRefusesMismatchedNames(t *testing.T) {
	set(t, strconv.Itoa(os.Getpid()), "2", "http")
	if _, err := Sockets(); err == nil {
		t.Fatal("one name for two sockets accepted")
	}
	set(t, strconv.Itoa(os.Getpid()), "0", "")
	if _, err := Sockets(); err == nil {
		t.Fatal("no socket accepted")
	}
}
