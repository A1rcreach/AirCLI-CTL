package fakekube

import (
	"encoding/json"
	"errors"
	"os"
	"os/signal"
	"syscall"
)

// Run is airctl-fakekube: it serves the cluster of --state (JSON State)
// on --addr and writes --kubeconfig, until SIGTERM or SIGINT; SIGHUP
// ends every open watch with 410 Gone (ExpireWatches).
func Run(args []string) error {
	var addr, kubeconfig, state string
	for i := 0; i < len(args); i++ {
		if i+1 >= len(args) {
			return errors.New(args[i] + " needs a value")
		}
		switch args[i] {
		case "--addr":
			addr = args[i+1]
		case "--kubeconfig":
			kubeconfig = args[i+1]
		case "--state":
			state = args[i+1]
		default:
			return errors.New("unknown argument " + args[i])
		}
		i++
	}
	if addr == "" || kubeconfig == "" {
		return errors.New("usage: airctl-fakekube --addr HOST:PORT --kubeconfig FILE [--state FILE]")
	}
	var st State
	if state != "" {
		b, err := os.ReadFile(state)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(b, &st); err != nil {
			return err
		}
	}
	s, err := ServeAt(addr, kubeconfig, st)
	if err != nil {
		return err
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	for x := range sig {
		if x == syscall.SIGHUP {
			s.ExpireWatches()
			continue
		}
		s.Close()
		return nil
	}
	return nil
}
