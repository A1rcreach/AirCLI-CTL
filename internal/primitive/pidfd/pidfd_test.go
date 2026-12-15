package pidfd

import (
	"os"
	"testing"
	"time"
)

func TestSignalWait(t *testing.T) {
	proc, err := os.StartProcess("/bin/sleep", []string{"/bin/sleep", "30"}, &os.ProcAttr{})
	if err != nil {
		t.Skip(err)
	}
	p, err := Open(uint32(proc.Pid))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if left := WaitAll([]*Proc{p}, 100*time.Millisecond); len(left) != 1 {
		t.Fatal("exited before the signal")
	}
	if err := p.Terminate(); err != nil {
		t.Fatal(err)
	}
	_, _ = proc.Wait()
	if left := WaitAll([]*Proc{p}, 5*time.Second); len(left) != 0 || !p.Exited() {
		t.Fatal("did not exit")
	}
	if err := p.Kill(); err != nil {
		t.Fatal("signal after exit:", err)
	}
}
