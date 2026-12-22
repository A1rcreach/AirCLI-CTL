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
		return fault.User(fault.NotFound, "err.detail.kube.kubeconfig", map[string]string{"kubeconfig": fmt.Sprint(path)}, "kubeconfig %s: %v", path, err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fault.User(fault.Unsupported, "err.detail.kube.kubeconfig_no_owner_information", map[string]string{"kubeconfig": fmt.Sprint(path)}, "kubeconfig %s: no owner information", path)
	}
	if st.Uid != 0 && int(st.Uid) != os.Geteuid() {
		return fault.User(fault.SafetyCheck, "err.detail.kube.kubeconfig_belongs_to_uid_not_root", map[string]string{"kubeconfig": fmt.Sprint(path), "uid": fmt.Sprint(st.Uid)}, "kubeconfig %s belongs to uid %d, not root", path, st.Uid)
	}
	if st.Mode&0o022 != 0 {
		return fault.User(fault.SafetyCheck, "err.detail.kube.kubeconfig_writable_group_others_mode", map[string]string{"kubeconfig": fmt.Sprint(path), "mode": fmt.Sprint(st.Mode & 0o777)}, "kubeconfig %s is writable by its group or others (mode %o)", path, st.Mode&0o777)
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
		return nil, fault.User(fault.Invalid, "err.detail.kube.kubeconfig", map[string]string{"kubeconfig": path}, "kubeconfig: %v", err)
	}
	if len(b) > maxKubeconfig {
		return nil, fault.User(fault.Invalid, "err.detail.kube.kubeconfig_is_larger_than_bytes", map[string]string{"name": fmt.Sprint(path), "value": fmt.Sprint(maxKubeconfig)}, "kubeconfig: %s is larger than %d bytes", path, maxKubeconfig)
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
		return cluster{}, fault.User(fault.Invalid, "err.detail.kube.kubeconfig", map[string]string{"kubeconfig": fmt.Sprint(path)}, "kubeconfig %s: %v", path, err)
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
		return cluster{}, fault.User(fault.Invalid, "err.detail.kube.kubeconfig_no_current_context", map[string]string{"kubeconfig": fmt.Sprint(path), "context": fmt.Sprint(ctxName)}, "kubeconfig %s: no current context %q", path, ctxName)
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
			return cluster{}, fault.User(fault.SafetyCheck, "err.detail.kube.kubeconfig_insecure_skip_tls_verify_refused", map[string]string{"kubeconfig": fmt.Sprint(path)}, "kubeconfig %s: insecure-skip-tls-verify is refused", path)
		}
		if cl.Proxy != "" {
			return cluster{}, fault.User(fault.Unsupported, "err.detail.kube.kubeconfig_proxy_url_is_not_supported", map[string]string{"kubeconfig": fmt.Sprint(path)}, "kubeconfig %s: proxy-url is not supported", path)
		}
		u, err := url.Parse(cl.Server)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return cluster{}, fault.User(fault.Invalid, "err.detail.kube.kubeconfig_server_https_url", map[string]string{"kubeconfig": fmt.Sprint(path), "server": fmt.Sprint(cl.Server)}, "kubeconfig %s: server %q is not an https URL", path, cl.Server)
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
				return cluster{}, fault.User(fault.Invalid, "err.detail.kube.kubeconfig_certificate_authority_data", map[string]string{"kubeconfig": fmt.Sprint(path)}, "kubeconfig %s: certificate-authority-data: %v", path, err)
			}
		case cl.CA != "":
			if ca, err = file(cl.CA); err != nil {
				return cluster{}, err
			}
		}
		if ca != nil {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(ca) {
				return cluster{}, fault.User(fault.Invalid, "err.detail.kube.kubeconfig_the_certificate_authority_hol", map[string]string{"kubeconfig": fmt.Sprint(path)}, "kubeconfig %s: the certificate authority holds no PEM certificate", path)
			}
			out.TLS.RootCAs = pool
		}
	}
	if !found {
		return cluster{}, fault.User(fault.Invalid, "err.detail.kube.kubeconfig_no_cluster", map[string]string{"kubeconfig": fmt.Sprint(path), "cluster": fmt.Sprint(cx.Cluster)}, "kubeconfig %s: no cluster %q", path, cx.Cluster)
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
			return cluster{}, fault.User(fault.SafetyCheck, "err.detail.kube.kubeconfig_user_authenticates_through_an", map[string]string{"kubeconfig": fmt.Sprint(path), "user": fmt.Sprint(x.Name)}, "kubeconfig %s: user %s authenticates through an exec plugin (a program the host agent would run); use a client certificate or a token", path, x.Name)
		case plugin(us.AuthProvider):
			return cluster{}, fault.User(fault.SafetyCheck, "err.detail.kube.kubeconfig_user_authenticates_through_an_2", map[string]string{"kubeconfig": fmt.Sprint(path), "user": fmt.Sprint(x.Name)}, "kubeconfig %s: user %s authenticates through an auth-provider plugin; use a client certificate or a token", path, x.Name)
		case us.TokenFile != "":
			return cluster{}, fault.User(fault.Unsupported, "err.detail.kube.kubeconfig_tokenfile_is_not_supported_pu", map[string]string{"kubeconfig": fmt.Sprint(path)}, "kubeconfig %s: tokenFile is not supported; put the token in the kubeconfig", path)
		case us.Username != "":
			return cluster{}, fault.User(fault.Unsupported, "err.detail.kube.kubeconfig_basic_authentication_supported", map[string]string{"kubeconfig": fmt.Sprint(path)}, "kubeconfig %s: basic authentication is not supported", path)
		}
		out.Token = us.Token
		cert, key := []byte(nil), []byte(nil)
		var err error
		if us.CertData != "" {
			if cert, err = base64.StdEncoding.DecodeString(us.CertData); err != nil {
				return cluster{}, fault.User(fault.Invalid, "err.detail.kube.kubeconfig_client_certificate_data", map[string]string{"kubeconfig": fmt.Sprint(path)}, "kubeconfig %s: client-certificate-data: %v", path, err)
			}
		} else if us.Cert != "" {
			if cert, err = file(us.Cert); err != nil {
				return cluster{}, err
			}
		}
		if us.KeyData != "" {
			if key, err = base64.StdEncoding.DecodeString(us.KeyData); err != nil {
				return cluster{}, fault.User(fault.Invalid, "err.detail.kube.kubeconfig_client_key_data", map[string]string{"kubeconfig": fmt.Sprint(path)}, "kubeconfig %s: client-key-data: %v", path, err)
			}
		} else if us.Key != "" {
			if key, err = file(us.Key); err != nil {
				return cluster{}, err
			}
		}
		if (cert == nil) != (key == nil) {
			return cluster{}, fault.User(fault.Invalid, "err.detail.kube.kubeconfig_user_has_a_client_certificate", map[string]string{"kubeconfig": fmt.Sprint(path), "user": fmt.Sprint(x.Name)}, "kubeconfig %s: user %s has a client certificate without its key or a key without its certificate", path, x.Name)
		}
		if cert != nil {
			pair, err := tls.X509KeyPair(cert, key)
			if err != nil {
				return cluster{}, fault.User(fault.Invalid, "err.detail.kube.kubeconfig_client_certificate", map[string]string{"kubeconfig": fmt.Sprint(path)}, "kubeconfig %s: client certificate: %v", path, err)
			}
			out.TLS.Certificates = []tls.Certificate{pair}
		}
		if cert == nil && out.Token == "" {
			return cluster{}, fault.User(fault.Invalid, "err.detail.kube.kubeconfig_user_neither_client_certificate_nor", map[string]string{"kubeconfig": fmt.Sprint(path), "user": fmt.Sprint(x.Name)}, "kubeconfig %s: user %s has neither a client certificate nor a token", path, x.Name)
		}
	}
	if !found {
		return cluster{}, fault.User(fault.Invalid, "err.detail.kube.kubeconfig_no_user", map[string]string{"kubeconfig": fmt.Sprint(path), "user": fmt.Sprint(cx.User)}, "kubeconfig %s: no user %q", path, cx.User)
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
		return fault.User(fault.SafetyCheck, "err.detail.kube.cluster_s_server_name_address_machine", map[string]string{"server": fmt.Sprint(host)}, "the cluster's server %s is a name, not an address of this machine (set runtimes.kube.allow_remote for a remote cluster)", host)
	}
	if ip.IsLoopback() {
		return nil
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return fault.User(fault.ServiceFailed, "err.detail.kube.list_this_machine_s_addresses", nil, "list this machine's addresses: %v", err)
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
			return nil
		}
	}
	return fault.User(fault.SafetyCheck, "err.detail.kube.cluster_s_server_address_machine_set", map[string]string{"server": fmt.Sprint(host)}, "the cluster's server %s is not an address of this machine (set runtimes.kube.allow_remote for a remote cluster)", host)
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
