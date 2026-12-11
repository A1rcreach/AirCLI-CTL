// Package credexec is the launcher for services that need a credential
// in an environment variable or an argument: systemd delivers
// credentials only as files in $CREDENTIALS_DIRECTORY, so the unit runs
// `airctl __credexec --env KEY=cred --arg N=cred -- argv...`, which reads
// the files and replaces itself with argv (execve, never a shell).
package credexec

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/sys/execx"
)

// Command is the hidden subcommand.
const Command = "__credexec"

const maxCred = 64 << 10

var (
	keyRe  = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
	nameRe = regexp.MustCompile(`^[a-z0-9_.-]{1,64}$`)
)

type plan struct {
	env  map[string]string // KEY → credential name
	args map[int]string    // argv index → credential name
	argv []string
}

func parse(args []string) (plan, error) {
	p := plan{env: map[string]string{}, args: map[int]string{}}
	for i := 0; i < len(args); i++ {
		switch a := args[i]; a {
		case "--":
			p.argv = args[i+1:]
			if len(p.argv) == 0 || !strings.HasPrefix(p.argv[0], "/") {
				return p, errors.New("the program after -- must be an absolute path")
			}
			for n := range p.args {
				if n < 1 || n >= len(p.argv) {
					return p, fmt.Errorf("--arg %d names no argument", n)
				}
			}
			return p, nil
		case "--env", "--arg":
			if i+1 >= len(args) {
				return p, fmt.Errorf("%s needs KEY=CREDENTIAL", a)
			}
			i++
			k, cred, ok := strings.Cut(args[i], "=")
			if !ok || !nameRe.MatchString(cred) {
				return p, fmt.Errorf("%s: bad credential mapping", a)
			}
			if a == "--env" {
				if !keyRe.MatchString(k) {
					return p, errors.New("--env: bad variable name")
				}
				p.env[k] = cred
			} else {
				n, err := strconv.Atoi(k)
				if err != nil {
					return p, errors.New("--arg: index must be a number")
				}
				p.args[n] = cred
			}
		default:
			return p, errors.New("usage: __credexec [--env KEY=CRED] [--arg N=CRED] -- PROGRAM ARGS")
		}
	}
	return p, errors.New("missing -- PROGRAM")
}

// read loads one credential file (trailing newline removed).
func read(dir, name string) (string, error) {
	f, err := os.Open(path.Join(dir, name))
	if err != nil {
		return "", fmt.Errorf("credential %s is not delivered: %w", name, err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxCred+1))
	if err != nil || len(b) > maxCred {
		return "", fmt.Errorf("credential %s cannot be read", name)
	}
	b = bytes.TrimSuffix(b, []byte("\n"))
	if bytes.IndexByte(b, 0) >= 0 {
		return "", fmt.Errorf("credential %s contains a NUL byte", name)
	}
	return string(b), nil
}

// build returns the argv and environment the target runs with.
func build(p plan, environ []string) ([]string, []string, error) {
	dir := ""
	for _, kv := range environ {
		if v, ok := strings.CutPrefix(kv, "CREDENTIALS_DIRECTORY="); ok {
			dir = v
		}
	}
	if !strings.HasPrefix(dir, "/") {
		return nil, nil, errors.New("CREDENTIALS_DIRECTORY is not set (run by systemd with LoadCredentialEncrypted=)")
	}
	argv := append([]string(nil), p.argv...)
	for n, cred := range p.args {
		v, err := read(dir, cred)
		if err != nil {
			return nil, nil, err
		}
		argv[n] = v
	}
	env := make([]string, 0, len(environ)+len(p.env))
	for _, kv := range environ {
		k, _, _ := strings.Cut(kv, "=")
		if _, replaced := p.env[k]; !replaced {
			env = append(env, kv)
		}
	}
	for k, cred := range p.env {
		v, err := read(dir, cred)
		if err != nil {
			return nil, nil, err
		}
		env = append(env, k+"="+v)
	}
	return argv, env, nil
}

// Main runs the launcher; it returns only on failure (exit code). Error
// messages never contain credential values.
func Main(args []string, stderr io.Writer) int {
	p, err := parse(args)
	if err == nil {
		var argv, env []string
		if argv, env, err = build(p, os.Environ()); err == nil {
			err = execx.Replace(argv, env)
			err = fmt.Errorf("exec %s: %w", p.argv[0], err)
		}
	}
	fmt.Fprintln(stderr, "airctl __credexec:", err)
	return 127
}
