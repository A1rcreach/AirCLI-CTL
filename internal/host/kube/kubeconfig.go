package kube

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Kubeconfigs are the places the distributions keep the cluster
// administrator's kubeconfig, in the order Probe looks (the host agent
// configuration's runtimes.kube.kubeconfig names one instead): k3s,
// RKE2, k0s, MicroK8s (a path from community answers, not from its
// documentation: a candidate only), kubeadm.
var Kubeconfigs = []string{
	"/etc/rancher/k3s/k3s.yaml",
	"/etc/rancher/rke2/rke2.yaml",
	"/var/lib/k0s/pki/admin.conf",
	"/var/snap/microk8s/current/credentials/client.config",
	"/etc/kubernetes/admin.conf",
}

// maxKubeconfig bounds a kubeconfig (and a file it names).
const maxKubeconfig = 1 << 20

// kubeconfig is the part of a kubeconfig airctl reads; every scalar is
// read as text (parseConfig), exec and auth-provider only to refuse them.
type kubeconfig struct {
	CurrentContext string `json:"current-context"`
	Clusters       []struct {
		Name    string `json:"name"`
		Cluster struct {
			Server        string `json:"server"`
			CA            string `json:"certificate-authority"`
			CAData        string `json:"certificate-authority-data"`
			Insecure      string `json:"insecure-skip-tls-verify"`
			TLSServerName string `json:"tls-server-name"`
			Proxy         string `json:"proxy-url"`
		} `json:"cluster"`
	} `json:"clusters"`
	Contexts []struct {
		Name    string `json:"name"`
		Context struct {
			Cluster string `json:"cluster"`
			User    string `json:"user"`
		} `json:"context"`
	} `json:"contexts"`
	Users []struct {
		Name string `json:"name"`
		User struct {
			Cert         string          `json:"client-certificate"`
			CertData     string          `json:"client-certificate-data"`
			Key          string          `json:"client-key"`
			KeyData      string          `json:"client-key-data"`
			Token        string          `json:"token"`
			TokenFile    string          `json:"tokenFile"`
			Username     string          `json:"username"`
			Exec         json.RawMessage `json:"exec"`
			AuthProvider json.RawMessage `json:"auth-provider"`
		} `json:"user"`
	} `json:"users"`
}

// cluster is how the host agent reaches its cluster: the API server's URL,
// the TLS configuration (the CA, the client certificate) and a bearer
// token ("" = none), with the context they came from.
type cluster struct {
	Context string
	Server  *url.URL
	TLS     *tls.Config
	Token   string
}

// trusted refuses a file that root (or the host agent's own account) does not
// own or that its group or others can write: whoever writes the
// kubeconfig chooses the cluster the host agent acts on.
func trusted(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return fault.New(fault.NotFound, "kubeconfig %s: %v", path, err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fault.New(fault.Unsupported, "kubeconfig %s: no owner information", path)
	}
	if st.Uid != 0 && int(st.Uid) != os.Geteuid() {
		return fault.New(fault.SafetyCheck, "kubeconfig %s belongs to uid %d, not root", path, st.Uid)
	}
	if st.Mode&0o022 != 0 {
		return fault.New(fault.SafetyCheck, "kubeconfig %s is writable by its group or others (mode %o)", path, st.Mode&0o777)
	}
	return nil
}

// readTrusted reads a file a kubeconfig names (trusted like it).
func readTrusted(path string) ([]byte, error) {
	if err := trusted(path); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fault.New(fault.Invalid, "kubeconfig: %v", err)
	}
	if len(b) > maxKubeconfig {
		return nil, fault.New(fault.Invalid, "kubeconfig: %s is larger than %d bytes", path, maxKubeconfig)
	}
	return b, nil
}

// load reads the kubeconfig at path and resolves its current context:
// only a client certificate or a static bearer token authenticate (an
// exec or auth-provider plugin would run a program inside the host agent),
// the server is https and, unless remote is allowed, on this machine (a
// loopback or local address).
func load(path string, remote bool) (cluster, error) {
	raw, err := readTrusted(path)
	if err != nil {
		return cluster{}, err
	}
	var kc kubeconfig
	if err := parseConfig(raw, &kc); err != nil {
		return cluster{}, fault.New(fault.Invalid, "kubeconfig %s: %v", path, err)
	}
	dir := filepath.Dir(path)
	file := func(p string) ([]byte, error) {
		if !filepath.IsAbs(p) {
			p = filepath.Join(dir, p)
		}
		return readTrusted(p)
	}
	ctxName := kc.CurrentContext
	ci := -1
	for i, c := range kc.Contexts {
		if c.Name == ctxName {
			ci = i
		}
	}
	if ci < 0 {
		return cluster{}, fault.New(fault.Invalid, "kubeconfig %s: no current context %q", path, ctxName)
	}
	cx := kc.Contexts[ci].Context
	out := cluster{Context: ctxName, TLS: &tls.Config{MinVersion: tls.VersionTLS12}}
	found := false
	for _, c := range kc.Clusters {
		if c.Name != cx.Cluster {
			continue
		}
		found = true
		cl := c.Cluster
		if b, _ := strconv.ParseBool(cl.Insecure); b {
			return cluster{}, fault.New(fault.SafetyCheck, "kubeconfig %s: insecure-skip-tls-verify is refused", path)
		}
		if cl.Proxy != "" {
			return cluster{}, fault.New(fault.Unsupported, "kubeconfig %s: proxy-url is not supported", path)
		}
		u, err := url.Parse(cl.Server)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return cluster{}, fault.New(fault.Invalid, "kubeconfig %s: server %q is not an https URL", path, cl.Server)
		}
		if !remote {
			if err := local(u.Hostname()); err != nil {
				return cluster{}, err
			}
		}
		out.Server = u
		out.TLS.ServerName = cl.TLSServerName
		var ca []byte
		switch {
		case cl.CAData != "":
			if ca, err = base64.StdEncoding.DecodeString(cl.CAData); err != nil {
				return cluster{}, fault.New(fault.Invalid, "kubeconfig %s: certificate-authority-data: %v", path, err)
			}
		case cl.CA != "":
			if ca, err = file(cl.CA); err != nil {
				return cluster{}, err
			}
		}
		if ca != nil {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(ca) {
				return cluster{}, fault.New(fault.Invalid, "kubeconfig %s: the certificate authority holds no PEM certificate", path)
			}
			out.TLS.RootCAs = pool
		}
	}
	if !found {
		return cluster{}, fault.New(fault.Invalid, "kubeconfig %s: no cluster %q", path, cx.Cluster)
	}
	found = false
	for _, x := range kc.Users {
		if x.Name != cx.User {
			continue
		}
		found = true
		us := x.User
		switch {
		case plugin(us.Exec):
			return cluster{}, fault.New(fault.SafetyCheck, "kubeconfig %s: user %s authenticates through an exec plugin (a program the host agent would run); use a client certificate or a token", path, x.Name)
		case plugin(us.AuthProvider):
			return cluster{}, fault.New(fault.SafetyCheck, "kubeconfig %s: user %s authenticates through an auth-provider plugin; use a client certificate or a token", path, x.Name)
		case us.TokenFile != "":
			return cluster{}, fault.New(fault.Unsupported, "kubeconfig %s: tokenFile is not supported; put the token in the kubeconfig", path)
		case us.Username != "":
			return cluster{}, fault.New(fault.Unsupported, "kubeconfig %s: basic authentication is not supported", path)
		}
		out.Token = us.Token
		cert, key := []byte(nil), []byte(nil)
		var err error
		if us.CertData != "" {
			if cert, err = base64.StdEncoding.DecodeString(us.CertData); err != nil {
				return cluster{}, fault.New(fault.Invalid, "kubeconfig %s: client-certificate-data: %v", path, err)
			}
		} else if us.Cert != "" {
			if cert, err = file(us.Cert); err != nil {
				return cluster{}, err
			}
		}
		if us.KeyData != "" {
			if key, err = base64.StdEncoding.DecodeString(us.KeyData); err != nil {
				return cluster{}, fault.New(fault.Invalid, "kubeconfig %s: client-key-data: %v", path, err)
			}
		} else if us.Key != "" {
			if key, err = file(us.Key); err != nil {
				return cluster{}, err
			}
		}
		if (cert == nil) != (key == nil) {
			return cluster{}, fault.New(fault.Invalid, "kubeconfig %s: user %s has a client certificate without its key or a key without its certificate", path, x.Name)
		}
		if cert != nil {
			pair, err := tls.X509KeyPair(cert, key)
			if err != nil {
				return cluster{}, fault.New(fault.Invalid, "kubeconfig %s: client certificate: %v", path, err)
			}
			out.TLS.Certificates = []tls.Certificate{pair}
		}
		if cert == nil && out.Token == "" {
			return cluster{}, fault.New(fault.Invalid, "kubeconfig %s: user %s has neither a client certificate nor a token", path, x.Name)
		}
	}
	if !found {
		return cluster{}, fault.New(fault.Invalid, "kubeconfig %s: no user %q", path, cx.User)
	}
	return out, nil
}

// plugin reports whether a raw plugin stanza is set.
func plugin(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s != "" && s != "null" && s != "\"\""
}

// local refuses a server host that is not this machine: localhost, a
// loopback address or an address of one of its interfaces (a name is
// never resolved).
func local(host string) error {
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fault.New(fault.SafetyCheck, "the cluster's server %s is a name, not an address of this machine (set runtimes.kube.allow_remote for a remote cluster)", host)
	}
	if ip.IsLoopback() {
		return nil
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return fault.New(fault.ServiceFailed, "list this machine's addresses: %v", err)
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
			return nil
		}
	}
	return fault.New(fault.SafetyCheck, "the cluster's server %s is not an address of this machine (set runtimes.kube.allow_remote for a remote cluster)", host)
}

// parseConfig reads a kubeconfig, JSON or YAML, into out with every
// scalar as text.
func parseConfig(raw []byte, out *kubeconfig) error {
	var tree any
	if t := strings.TrimSpace(string(raw)); strings.HasPrefix(t, "{") {
		if err := json.Unmarshal(raw, &tree); err != nil {
			return err
		}
	} else {
		var err error
		if tree, err = parseYAML(string(raw)); err != nil {
			return err
		}
	}
	b, err := json.Marshal(texts(tree))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

// texts turns every scalar of a parsed tree into its text, keeping
// mappings (exec, auth-provider) as they are.
func texts(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			x[k] = texts(e)
		}
		return x
	case []any:
		for i, e := range x {
			x[i] = texts(e)
		}
		return x
	case nil:
		return ""
	case string:
		return x
	case bool:
		return strconv.FormatBool(x)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	}
	return fmt.Sprint(v)
}
