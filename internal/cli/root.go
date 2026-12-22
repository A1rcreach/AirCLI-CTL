// Package cli is the thin airctl client: parse flags, send one API
// request, render the result. It never touches system files.
package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/apiclient"
	"github.com/A1rcreach/AirCLI-CTL/internal/i18n"
)

// ExitUnavailable is the exit status when the host agent cannot be reached.
const ExitUnavailable = 6

type env struct {
	socket string
	remote remote
	json   bool
	yes    bool
	out    io.Writer
	in     io.Reader
	tty    bool // in is a terminal: questions may be asked
	cat    *i18n.Catalog
}

// LangFlag is the persistent flag that selects the message language. The
// composition root reads it before the tree is built (help texts are
// localized at construction); see Language.
const LangFlag = "lang"

// Language picks the message locale: --lang, then AIRCTL_LANG, then the
// POSIX locale variables (LC_ALL, LC_MESSAGES, LANG); the catalog's
// fallback (en) otherwise. getenv is os.Getenv in the binary.
func Language(args []string, getenv func(string) string) string {
	flag := ""
	for i, a := range args {
		if v, ok := strings.CutPrefix(a, "--"+LangFlag+"="); ok {
			flag = v
		} else if a == "--"+LangFlag && i+1 < len(args) {
			flag = args[i+1]
		}
	}
	return i18n.Resolve(flag, getenv("AIRCTL_LANG"), getenv("LC_ALL"), getenv("LC_MESSAGES"), getenv("LANG"))
}

// Localize replaces every command's short help with the catalog text of
// its key, cli.cmd.<command path with dots> (commands without a key keep
// their text).
func Localize(root *cobra.Command, lang string) {
	cat := i18n.For(lang)
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if s, ok := cat.Lookup(commandKey(c)); ok {
			c.Short = s
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(root)
}

func commandKey(c *cobra.Command) string {
	return "cli.cmd." + strings.ReplaceAll(c.CommandPath(), " ", ".")
}

// ErrorText renders an error for the terminal: API errors get the
// catalog title of their code, then the host agent's detail.
func ErrorText(err error, lang string) string {
	cat := i18n.For(lang)
	var ue *usageError
	if errors.As(err, &ue) && ue.key != "" {
		return cat.T(ue.key, ue.args)
	}
	var ae *api.Error
	if !errors.As(err, &ae) {
		return err.Error()
	}
	text := ae.Text
	if text.Key == "" {
		text = api.DetailOf(ae.Code)
	}
	return cat.T("cli.error", map[string]string{"title": cat.T(ae.Code.MessageKey(), nil), "code": string(ae.Code), "detail": cat.T(text.Key, text.Args)})
}

// NewRoot builds the command tree. Extra local commands (daemon, admin)
// are added by the composition root.
func NewRoot(out io.Writer, in io.Reader, lang string) *cobra.Command {
	e := &env{out: out, in: in, cat: i18n.For(lang)}
	if f, ok := in.(*os.File); ok {
		if st, err := f.Stat(); err == nil {
			e.tty = st.Mode()&os.ModeCharDevice != 0
		}
	}
	root := &cobra.Command{
		Use:           "airctl",
		Short:         "AirCreach server control (talks to airctld)",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetOut(out)
	root.PersistentFlags().StringVar(&e.socket, "socket", "", "socket to use (default: the control service's "+apiclient.CTLSocket+"; root's machine-side requests: the host agent's "+apiclient.DefaultSocket+")")
	root.PersistentFlags().BoolVar(&e.json, "json", false, "print the raw API result as JSON")
	root.PersistentFlags().StringVar(&e.remote.addr, "remote", os.Getenv("AIRCTL_REMOTE"), "remote control service's CLI entry host:port (default AIRCTL_REMOTE; usually an SSH tunnel)")
	root.PersistentFlags().StringVar(&e.remote.certFile, "remote-cert", os.Getenv("AIRCTL_REMOTE_CERT"), "--remote credential: your remote CLI certificate (from cert remote-cli issue; default AIRCTL_REMOTE_CERT)")
	root.PersistentFlags().StringVar(&e.remote.certKeyFile, "remote-cert-key", os.Getenv("AIRCTL_REMOTE_CERT_KEY"), "--remote credential: the private key of your remote CLI certificate (default AIRCTL_REMOTE_CERT_KEY; yours, mode 0600)")
	root.PersistentFlags().StringVar(&e.remote.sessionFile, "session-file", defaultSessionFile(), "where identity login keeps the remote session token")
	root.PersistentFlags().String(LangFlag, lang, "message language ("+strings.Join(i18n.Locales(), ", ")+"; default from AIRCTL_LANG, LC_ALL, LC_MESSAGES, LANG)")
	root.AddCommand(
		group("identity", "accounts and who is asking", e.whoami(), e.login(), e.logout(), e.passwd(), e.totpCmd(), e.sessionCmd(), e.tokenCmd(), e.accountCmd()), e.ssoCmd(), e.status(), e.health(), e.events(),
		e.serviceCmd(), e.userCmd(), e.groupCmd(), e.keyCmd(), e.sshdCmd(), e.gatewayCmd(), e.certCmd(), e.nodeCmd(), e.settingCmd(), e.systemCmd(),
		e.aptCmd(), e.auditCmd(), e.policyCmd(), e.reconcileCmd(), e.secretCmd(), e.notifyCmd(), e.runtimeCmd(), e.jitCmd(),
	)
	return root
}

// ExitCode maps an error from Execute to the process exit status.
func ExitCode(err error) int {
	if err == nil {
		return 0
	}
	var ue *apiclient.UnavailableError
	if errors.As(err, &ue) {
		return ExitUnavailable
	}
	var ae *api.Error
	if errors.As(err, &ae) {
		return ae.Code.ExitCode()
	}
	var xs *exitStatus
	if errors.As(err, &xs) {
		return xs.code
	}
	var ve *usageError
	if errors.As(err, &ve) {
		return 2
	}
	if strings.Contains(err.Error(), "unknown command") || strings.Contains(err.Error(), "flag") || strings.Contains(err.Error(), "arg") {
		return 2
	}
	return 1
}

type usageError struct {
	msg  string
	key  string
	args map[string]string
}

func (e *usageError) Error() string {
	if e.key != "" {
		return i18n.For("en").T(e.key, e.args)
	}
	return e.msg
}

func usagef(format string, a ...any) error { return &usageError{msg: fmt.Sprintf(format, a...)} }

func usagek(key string, args map[string]string) error { return &usageError{key: key, args: args} }

// call sends one request and renders the result with render (or JSON).
func (e *env) call(op api.Op, params any, out any, render func()) error {
	raw, err := e.fetch(op, params, out)
	if err != nil {
		return err
	}
	if e.json || render == nil {
		return e.printJSON(raw)
	}
	render()
	return nil
}

// fetch sends one request and decodes its result into out (when not
// nil) without printing anything.
func (e *env) fetch(op api.Op, params any, out any) (json.RawMessage, error) {
	c, env, err := e.connect(op, true)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	var raw json.RawMessage
	if err := c.CallAs(env, op, params, &raw); err != nil {
		return nil, err
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return nil, err
		}
	}
	return raw, nil
}

// ask asks a [y/N] question on the terminal; anything but y/yes is no.
func (e *env) ask(question string) bool {
	fmt.Fprintf(e.out, "%s %s ", question, e.cat.T("cli.confirm.suffix", nil))
	line, _ := bufio.NewReader(e.in).ReadString('\n')
	a := strings.ToLower(strings.TrimSpace(line))
	return a == "y" || a == "yes"
}

func (e *env) printJSON(raw json.RawMessage) error {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Fprintln(e.out, string(b))
	return nil
}

// say prints one catalog sentence.
func (e *env) say(key string, args map[string]string) {
	fmt.Fprintln(e.out, e.cat.T(key, args))
}

// write performs a confirmed write operation and prints its OpResult.
// confirm asks the catalog sentence unless --yes was given. An empty key
// skips the question (the caller already confirmed).
func (e *env) confirm(key string, args map[string]string) error {
	if e.yes || key == "" {
		return nil
	}
	fmt.Fprintf(e.out, "%s %s ", e.cat.T(key, args), e.cat.T("cli.confirm.suffix", nil))
	line, _ := bufio.NewReader(e.in).ReadString('\n')
	if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
		return usagek("cli.confirm.refused", nil)
	}
	return nil
}

func (e *env) write(op api.Op, params any, key string, args map[string]string) error {
	if err := e.confirm(key, args); err != nil {
		return err
	}
	var r api.OpResult
	return e.call(op, params, &r, func() {
		fmt.Fprintln(e.out, e.text(r.Text))
		if r.OpID != "" {
			e.say("cli.status.op", map[string]string{"id": r.OpID})
		}
	})
}

// previewed runs a write that can be previewed: it asks for the change
// with dry_run first and shows it, then (unless dryRun) confirms and runs
// it for real. show prints the result decoded into out.
func (e *env) previewed(op api.Op, params api.DryRunner, dryRun *bool, key string, args map[string]string, show func(dry bool), out any) error {
	setDry(params, true)
	if err := e.call(op, params, out, func() { show(true) }); err != nil || *dryRun {
		return err
	}
	if err := e.confirm(key, args); err != nil {
		return err
	}
	setDry(params, false)
	carryPreview(params, out)
	return e.call(op, params, out, func() { show(false) })
}

// carryPreview puts the preview digest a dry run answered into the
// params of the real run, for the writes that bind to it.
func carryPreview(p api.DryRunner, out any) {
	if a, ok := p.(*api.ServiceAdoptParams); ok {
		r := out.(*api.ServiceAdoptResult)
		a.Preview = r.Preview
		if a.Process != nil && r.Process != nil {
			a.Process.Start = r.Process.Process.Start // the process the preview showed
		}
	}
}

// setDry sets the dry_run field of previewable params.
func setDry(p api.DryRunner, dry bool) {
	switch p := p.(type) {
	case *api.AccessRoleEditParams:
		p.DryRun = dry
	case *api.AccessRoleResetParams:
		p.DryRun = dry
	case *api.AccessRoleRollbackParams:
		p.DryRun = dry
	case *api.AccountRoleParams:
		p.DryRun = dry
	case *api.ServiceAdoptParams:
		p.DryRun = dry
	case *api.AccessGrantCreateParams:
		p.DryRun = dry
	case *api.AccessGrantRevokeParams:
		p.DryRun = dry
	}
}

// change prints what a role change does.
func (e *env) change(c api.RoleChange, accounts string) {
	if c.Admin {
		e.say("cli.status.change.admin", nil)
	}
	for _, r := range c.Added {
		fmt.Fprintf(e.out, "  + %s%s\n", strings.Join(r.Ops, " "), selectorText(r.Selector))
	}
	for _, r := range c.Removed {
		fmt.Fprintf(e.out, "  - %s%s\n", strings.Join(r.Ops, " "), selectorText(r.Selector))
	}
	if !c.Admin && len(c.Added)+len(c.Removed) == 0 {
		e.say("cli.status.change.none", nil)
	}
	if accounts != "" {
		e.say("cli.status.change.accounts", map[string]string{"label": accounts, "n": strconv.FormatInt(c.Accounts, 10)})
	}
}

func selectorText(s api.Selector) string {
	var parts []string
	if s.Kind != "" {
		parts = append(parts, "kind="+s.Kind)
	}
	keys := make([]string, 0, len(s.Attrs))
	for k := range s.Attrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts = append(parts, k+"="+strings.Join(s.Attrs[k], ","))
	}
	if len(parts) == 0 {
		return ""
	}
	return " [" + strings.Join(parts, " ") + "]"
}

func (e *env) yesFlag(c *cobra.Command) *cobra.Command {
	c.Flags().BoolVarP(&e.yes, "yes", "y", false, "do not ask for confirmation")
	return c
}

func group(use, short string, children ...*cobra.Command) *cobra.Command {
	c := &cobra.Command{Use: use, Short: short, Args: cobra.NoArgs, RunE: func(c *cobra.Command, _ []string) error { return c.Help() }}
	c.AddCommand(children...)
	return c
}

func readKeyArg(key, file string) (string, error) {
	switch {
	case key != "" && file != "":
		return "", usagek("cli.usage.key_choice", nil)
	case key != "":
		return key, nil
	case file != "":
		b, err := os.ReadFile(file) // caller's own file, read with caller's rights
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	return "", usagek("cli.usage.key_required", nil)
}
