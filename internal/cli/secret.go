package cli

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

const maxSecret = 64 << 10

// readSecret reads a secret value from stdin (--from-stdin: everything,
// one trailing newline removed) or from the terminal without echo. A
// value is never accepted as an argument.
func (e *env) readSecret(fromStdin bool) ([]byte, error) {
	if fromStdin {
		b, err := io.ReadAll(io.LimitReader(e.in, maxSecret+1))
		if err != nil {
			return nil, err
		}
		if len(b) > maxSecret {
			return nil, usagef("the value exceeds %d bytes", maxSecret)
		}
		return bytes.TrimSuffix(b, []byte("\n")), nil
	}
	f, ok := e.in.(*os.File)
	if !ok {
		return nil, usagef("no terminal: pass the value on stdin with --from-stdin")
	}
	fd := int(f.Fd())
	old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, usagef("no terminal: pass the value on stdin with --from-stdin")
	}
	quiet := *old
	quiet.Lflag &^= unix.ECHO
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &quiet); err != nil {
		return nil, err
	}
	defer unix.IoctlSetTermios(fd, unix.TCSETS, old)
	fmt.Fprint(os.Stderr, "value (not echoed): ")
	line, err := bufio.NewReader(io.LimitReader(f, maxSecret+1)).ReadBytes('\n')
	fmt.Fprintln(os.Stderr)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return bytes.TrimSuffix(line, []byte("\n")), nil
}

func (e *env) renderSecret(s api.SecretInfo) {
	line := func(k, v string) { fmt.Fprintf(e.out, "%-16s %s\n", k+":", v) }
	line("name", s.Name)
	line("reference", s.Ref)
	line("current version", strconv.Itoa(s.Current))
	line("key", s.KeyMode)
	line("created", s.CreatedBy+" at "+time.Unix(s.CreatedAt, 0).Format(time.RFC3339))
	if s.RotatedAt > 0 {
		line("rotated", time.Unix(s.RotatedAt, 0).Format(time.RFC3339))
	}
	if s.Note != "" {
		line("note", s.Note)
	}
	line("used by", or(strings.Join(s.Bindings, ", "), "-"))
	for _, v := range s.Versions {
		line("version "+strconv.Itoa(v.Version), v.State+" since "+time.Unix(v.CreatedAt, 0).Format(time.RFC3339))
	}
}

func or(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func (e *env) secretCmd() *cobra.Command {
	var fromStdin bool
	var note string
	value := func(name string, op api.Op, prompt string) error {
		if fromStdin && op == api.OpSecretRotate && !e.yes {
			return usagef("--from-stdin needs --yes (stdin carries the value)")
		}
		if op == api.OpSecretRotate && !fromStdin {
			if err := e.confirm(prompt); err != nil {
				return err
			}
		}
		v, err := e.readSecret(fromStdin)
		if err != nil {
			return err
		}
		defer clear(v)
		saved := e.yes
		e.yes = true // confirmed above; stdin is the value
		defer func() { e.yes = saved }()
		return e.write(op, api.SecretSetParams{Name: name, Value: v, Note: note}, "")
	}
	set := e.yesFlag(&cobra.Command{Use: "set NAME", Short: "store a new secret (value from the terminal or --from-stdin, never an argument)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error { return value(a[0], api.OpSecretSet, "") }})
	rotate := e.yesFlag(&cobra.Command{Use: "rotate NAME", Short: "store a new version and restart every installed service using it", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return value(a[0], api.OpSecretRotate, fmt.Sprintf("rotate %s and restart the services using it?", a[0]))
		}})
	for _, c := range []*cobra.Command{set, rotate} {
		c.Flags().BoolVar(&fromStdin, "from-stdin", false, "read the value from stdin")
		c.Flags().StringVar(&note, "note", "", "what the secret is for")
	}
	list := &cobra.Command{Use: "list", Short: "secrets (metadata only)", Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			var r api.SecretListResult
			return e.call(api.OpSecretList, api.Empty{}, &r, func() {
				var rows [][]string
				for _, s := range r.Secrets {
					rows = append(rows, []string{s.Name, strconv.Itoa(s.Current), or(strings.Join(s.Bindings, ","), "-"), s.Note})
				}
				e.table("NAME\tVERSION\tUSED BY\tNOTE", rows)
			})
		}}
	show := &cobra.Command{Use: "show NAME", Short: "one secret's metadata and versions", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.SecretInfo
			return e.call(api.OpSecretShow, api.NameParams{Name: a[0]}, &r, func() { e.renderSecret(r) })
		}}
	del := e.yesFlag(&cobra.Command{Use: "delete NAME", Short: "delete a secret no service references", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpSecretDelete, api.NameParams{Name: a[0]}, fmt.Sprintf("delete secret %s and all its versions?", a[0]))
		}})
	prune := e.yesFlag(&cobra.Command{Use: "prune NAME", Short: "remove versions retired by a rotation", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpSecretPrune, api.NameParams{Name: a[0]}, fmt.Sprintf("remove the old versions of %s?", a[0]))
		}})
	return group("secret", "secrets delivered to services as encrypted credentials", set, rotate, list, show, del, prune)
}
