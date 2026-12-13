package caddy

import "net"

// fakeListen picks a free loopback port for the stand-in's TLS.
type fakeListen struct{}

func (fakeListen) addr() (string, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	defer l.Close()
	return l.Addr().String(), nil
}
