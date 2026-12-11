package svc3

import (
	"crypto/rand"
	"time"
)

func id() ([]byte, time.Time) {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return b, time.Now()
}
