package mux

import (
	"io"
	"net"
	"sync"
	"testing"
)

const (
	testStreamControl byte = 0x01
	testStreamOpRPC   byte = 0x03
)

func TestBidirectionalTypedStreams(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	client, err := Client(c1, nil)
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	defer client.Close()

	server, err := Server(c2, nil)
	if err != nil {
		t.Fatalf("server: %v", err)
	}
	defer server.Close()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		typ, st, err := server.AcceptTyped()
		if err != nil {
			t.Errorf("server accept: %v", err)
			return
		}
		defer st.Close()
		if typ != testStreamControl {
			t.Errorf("got type %d, want %d", typ, testStreamControl)
		}
		buf := make([]byte, 5)
		if _, err := io.ReadFull(st, buf); err != nil {
			t.Errorf("server read: %v", err)
			return
		}
		if _, err := st.Write([]byte("world")); err != nil {
			t.Errorf("server write: %v", err)
		}
	}()

	// Client -> Server on testStreamControl
	st, err := client.OpenTyped(testStreamControl)
	if err != nil {
		t.Fatalf("client open: %v", err)
	}
	if _, err := st.Write([]byte("hello")); err != nil {
		t.Fatalf("client write: %v", err)
	}
	reply := make([]byte, 5)
	if _, err := io.ReadFull(st, reply); err != nil {
		t.Fatalf("client read: %v", err)
	}
	if string(reply) != "world" {
		t.Fatalf("got %q, want world", reply)
	}
	_ = st.Close()
	wg.Wait()

	// Server -> Client on StreamOpRPC
	wg.Add(1)
	go func() {
		defer wg.Done()
		typ, cst, err := client.AcceptTyped()
		if err != nil {
			t.Errorf("client accept: %v", err)
			return
		}
		defer cst.Close()
		if typ != testStreamOpRPC {
			t.Errorf("got type %d, want %d", typ, testStreamOpRPC)
		}
		_, _ = cst.Write([]byte("pong"))
	}()

	sst, err := server.OpenTyped(testStreamOpRPC)
	if err != nil {
		t.Fatalf("server open: %v", err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(sst, got); err != nil {
		t.Fatalf("server read: %v", err)
	}
	if string(got) != "pong" {
		t.Fatalf("got %q, want pong", got)
	}
	_ = sst.Close()
	wg.Wait()
}
