package fakecaddy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/unixhttp"
)

// selfSigned writes a self-signed pair for host into dir; it returns the
// paths and the leaf's DER.
func selfSigned(t *testing.T, dir, host string) (crt, key string, der []byte) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), nil)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{host}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ = x509.CreateCertificate(nil, tmpl, tmpl, k.Public(), k)
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	crt, key = filepath.Join(dir, host+".crt"), filepath.Join(dir, host+".key")
	_ = os.WriteFile(crt, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), 0o600)
	return crt, key, der
}

// A load whose tls line names readable files serves the site over TLS
// with that certificate (by SNI) on every descriptor its bind line names,
// and the http block's descriptor answers plain HTTP; one naming a
// missing file is refused with 500 and the running configuration stays.
func TestLoadServesTLS(t *testing.T) {
	dir := t.TempDir()
	ls := map[int]net.Listener{}
	for _, fd := range []int{3, 4, 5} {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ls[fd] = l
	}
	listener := func(fd int) (net.Listener, error) {
		if l := ls[fd]; l != nil {
			return l, nil
		}
		return nil, fmt.Errorf("descriptor %d is not open", fd)
	}
	a, err := Serve(filepath.Join(dir, "admin.sock"), "", Options{Listener: listener})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	load := func(conf string) int {
		res, err := unixhttp.Client{Socket: a.Socket}.Do(context.Background(), http.MethodPost, "/load", "text/caddyfile", []byte(conf))
		if err != nil {
			t.Fatal(err)
		}
		return res.Status
	}
	crt, key, der := selfSigned(t, dir, "a.example.org")
	good := "{\n\tadmin unix/" + a.Socket + "\n\tservers {\n\t\tprotocols h1 h2\n\t}\n}\n\nhttps://a.example.org {\n\tbind fd/4 fd/5\n\ttls " + crt + " " + key + "\n\treverse_proxy 127.0.0.1:1\n}\n\nhttp:// {\n\tbind fd/3\n}\n"
	if code := load(good); code != http.StatusOK {
		t.Fatalf("load: %d", code)
	}
	for _, fd := range []int{4, 5} {
		conn, err := tls.Dial("tcp", ls[fd].Addr().String(), &tls.Config{ServerName: "a.example.org", InsecureSkipVerify: true})
		if err != nil {
			t.Fatalf("fd %d: %v", fd, err)
		}
		got := sha256.Sum256(conn.ConnectionState().PeerCertificates[0].Raw)
		conn.Close()
		if got != sha256.Sum256(der) {
			t.Fatalf("fd %d served another certificate", fd)
		}
	}
	if _, err := tls.Dial("tcp", ls[4].Addr().String(), &tls.Config{ServerName: "other.example.org", InsecureSkipVerify: true}); err == nil {
		t.Fatal("a host without a site got a certificate")
	}
	resp, err := http.Get("http://" + ls[3].Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("http listener: %s", resp.Status)
	}
	missing := strings.ReplaceAll(good, key, filepath.Join(dir, "gone.key"))
	if code := load(missing); code != http.StatusInternalServerError {
		t.Fatalf("load naming a missing key: %d", code)
	}
	if cur, _ := Running(a.Socket); cur != string(Adapt(good)) {
		t.Fatalf("running %s after the refused load", cur)
	}
}

// POST /stop closes the listeners at once, lets an open request finish
// within grace_period and then closes the admin endpoint; the sites name
// the stand-in's version.
func TestStopDrains(t *testing.T) {
	dir := t.TempDir()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	a, err := Serve(filepath.Join(dir, "admin.sock"), "", Options{Version: "9.9", Listener: func(fd int) (net.Listener, error) {
		if fd == 4 {
			return l, nil
		}
		return nil, fmt.Errorf("descriptor %d is not open", fd)
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	crt, key, _ := selfSigned(t, dir, "s.example.org")
	conf := "{\n\tadmin unix/" + a.Socket + "\n\tservers {\n\t\tprotocols h1 h2\n\t}\n\tgrace_period 5s\n}\n\nhttps://s.example.org {\n\tbind fd/4\n\ttls " + crt + " " + key + "\n}\n"
	admin := unixhttp.Client{Socket: a.Socket}
	if res, err := admin.Do(context.Background(), http.MethodPost, "/load", "text/caddyfile", []byte(conf)); err != nil || res.Status != http.StatusOK {
		t.Fatalf("load %v %v", res, err)
	}
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{ServerName: "s.example.org", InsecureSkipVerify: true}, DisableKeepAlives: true}}
	get := func(path string) (*http.Response, error) {
		req, _ := http.NewRequest(http.MethodGet, "https://"+addr+path, nil)
		req.Host = "s.example.org"
		return c.Do(req)
	}
	r, err := get("/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if string(b) != "fakecaddy 9.9 s.example.org" {
		t.Fatalf("answer %q", b)
	}
	slowResp, err := get(SlowPath + "?s=1")
	if err != nil {
		t.Fatal(err)
	}
	if stop, err := admin.Do(context.Background(), http.MethodPost, "/stop", "", nil); err != nil || stop.Status != http.StatusOK {
		t.Fatalf("stop %v %v", stop, err)
	}
	body, err := io.ReadAll(slowResp.Body)
	slowResp.Body.Close()
	if err != nil || !strings.HasSuffix(string(body), "done\n") {
		t.Fatalf("the open request was cut: %q %v", body, err)
	}
	select {
	case err := <-a.done:
		if !errors.Is(err, http.ErrServerClosed) {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the admin endpoint did not close")
	}
	if _, err := get("/"); err == nil {
		t.Fatal("a new connection was served after the stop")
	}
}

// TestLoadRefusesHTTP3OnDescriptors: like the real caddy, a configuration
// whose https sites bind inherited descriptors with HTTP/3 left on is
// refused, and one with "protocols h1 h2" is not.
func TestLoadRefusesHTTP3OnDescriptors(t *testing.T) {
	site := "\n\nhttps://s.example.org {\n\tbind fd/4\n}\n"
	if !quicOnFD("{\n\tadmin unix//x\n}" + site) {
		t.Fatal("h3 on fd/4 accepted")
	}
	if quicOnFD("{\n\tadmin unix//x\n\tservers {\n\t\tprotocols h1 h2\n\t}\n}" + site) {
		t.Fatal("protocols h1 h2 refused")
	}
	if !quicOnFD("{\n\tservers {\n\t\tprotocols h1 h2 h3\n\t}\n}" + site) {
		t.Fatal("explicit h3 on fd/4 accepted")
	}
	if quicOnFD("{\n\tadmin unix//x\n}\n\nhttp://s.example.org {\n\tbind fd/3\n}\n") {
		t.Fatal("plain http block refused")
	}
}
