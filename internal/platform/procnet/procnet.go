// Package procnet lists listening TCP ports from /proc/net/tcp{,6}.
package procnet

import (
	"bufio"
	"os"
	"sort"
	"strconv"
	"strings"
)

// Proc implements ports.Ports.
type Proc struct{ Root string } // "/proc"

// Listening returns sorted unique listening TCP ports.
func (p *Proc) Listening() ([]int, error) {
	root := p.Root
	if root == "" {
		root = "/proc"
	}
	set := map[int]bool{}
	for _, f := range []string{"/net/tcp", "/net/tcp6"} {
		fh, err := os.Open(root + f)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(fh)
		for sc.Scan() {
			fs := strings.Fields(sc.Text())
			if len(fs) < 4 || fs[3] != "0A" {
				continue
			}
			i := strings.LastIndexByte(fs[1], ':')
			if i < 0 {
				continue
			}
			if n, err := strconv.ParseUint(fs[1][i+1:], 16, 16); err == nil {
				set[int(n)] = true
			}
		}
		fh.Close()
	}
	out := make([]int, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Ints(out)
	return out, nil
}
