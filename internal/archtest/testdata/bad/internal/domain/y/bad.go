package y

import (
	"os"
	"time"
)

var _ = os.Getpid

func now() time.Time { return time.Now() }
