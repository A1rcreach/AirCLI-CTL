package cli

import (
	"bufio"
	"bytes"
	"cmp"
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
			return nil, usagek("cli.usage.secret_size", map[string]string{"max": strconv.Itoa(maxSecret)})
		}
		return bytes.TrimSuffix(b, []byte("\n")), nil
	}
	f, ok := e.in.(*os.File)
	if !ok {
		return nil, usagek("cli.usage.secret_stdin", nil)
	}
	fd := int(f.Fd())
	old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, usagek("cli.usage.secret_stdin", nil)
	}
	quiet := *old
	quiet.Lflag &^= unix.ECHO
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &quiet); err != nil {
		return nil, err
	}
	defer unix.IoctlSetTermios(fd, unix.TCSETS, old)
	fmt.Fprint(os.Stderr, e.cat.T("cli.status.secret.prompt", nil))
	line, err := bufio.NewReader(io.LimitReader(f, maxSecret+1)).ReadBytes('\n')
	fmt.Fprintln(os.Stderr)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return bytes.TrimSuffix(line, []byte("\n")), nil
}

func (e *env) renderSecret(s api.SecretInfo) {
	line := func(k, v string) {
		e.say("cli.status.secret.line", map[string]string{"label": e.cat.T(k, nil), "value": v})
	}
	line("cli.status.secret.name", s.Name)
	line("cli.status.secret.reference", s.Ref)
	line("cli.status.secret.version", strconv.Itoa(s.Current))
	line("cli.status.secret.key", s.KeyMode)
	line("cli.status.secret.created", s.CreatedBy+" "+time.Unix(s.CreatedAt, 0).Format(time.RFC3339))
	if s.RotatedAt > 0 {
		line("cli.status.secret.rotated", time.Unix(s.RotatedAt, 0).Format(time.RFC3339))
	}
	if s.Note != "" {
		line("cli.status.secret.note", s.Note)
	}
	line("cli.status.secret.used", cmp.Or(strings.Join(s.Bindings, ", "), "-"))
	for _, v := range s.Versions {
		e.say("cli.status.secret.line", map[string]string{"label": e.cat.T("cli.status.secret.version_line", map[string]string{"n": strconv.Itoa(v.Version)}), "value": v.State + " " + time.Unix(v.CreatedAt, 0).Format(time.RFC3339)})
	}
}

func (e *env) secretCmd() *cobra.Command {
	var fromStdin bool
	var note string
	value := func(name string, op api.Op, confirm string) error {
		if fromStdin && !e.yes {
			return usagek("cli.usage.secret_stdin_yes", nil)
		}
		if !fromStdin {
			if err := e.confirm(confirm, map[string]string{"name": name}); err != nil {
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
		return e.write(op, api.SecretSetParams{Name: name, Value: v, Note: note}, "", nil)
	}
	set := e.yesFlag(&cobra.Command{Use: "set NAME", Short: "store a new secret (value from the terminal or --from-stdin, never an argument)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return value(a[0], api.OpSecretSet, "cli.confirm.secret.set")
		}})
	rotate := e.yesFlag(&cobra.Command{Use: "rotate NAME", Short: "store a new version and restart every installed service using it", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return value(a[0], api.OpSecretRotate, "cli.confirm.secret.rotate")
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
					rows = append(rows, []string{s.Name, strconv.Itoa(s.Current), cmp.Or(strings.Join(s.Bindings, ","), "-"), s.Note})
				}
				e.table("cli.table.secret", rows)
			})
		}}
	show := &cobra.Command{Use: "show NAME", Short: "one secret's metadata and versions", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.SecretInfo
			return e.call(api.OpSecretShow, api.NameParams{Name: a[0]}, &r, func() { e.renderSecret(r) })
		}}
	del := e.yesFlag(&cobra.Command{Use: "delete NAME", Short: "delete a secret no service references", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpSecretDelete, api.NameParams{Name: a[0]}, "cli.confirm.secret.delete", map[string]string{"name": a[0]})
		}})
	prune := e.yesFlag(&cobra.Command{Use: "prune NAME", Short: "remove versions retired by a rotation", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpSecretPrune, api.NameParams{Name: a[0]}, "cli.confirm.secret.prune", map[string]string{"name": a[0]})
		}})
	return group("secret", "secrets delivered to services as encrypted credentials", set, rotate, list, show, del, prune)
}
