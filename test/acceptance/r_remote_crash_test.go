//go:build harness

package acceptance

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// The link CA's record and the remote certificate the linkca.* crash
// frames change directly in the host agent (no CTL request).
const (
	linkCARecord = root + "/.airctl/secrets/linkca/issued.json"
	crashRemote  = "crca"
)

// crashRemoteFrom is the current serial of crashRemote before a crashed
// plan ("" none).
var crashRemoteFrom string

// remoteSerial is the current serial of the remote certificate name in
// the link CA's record ("" none).
func remoteSerial(name string) string { return linkSerial(api.ChannelRemotePrefix + name) }

// linkSerial is the current serial of link in the link CA's record (""
// none).
func linkSerial(link string) string {
	raw, err := os.ReadFile(linkCARecord)
	if err != nil {
		return ""
	}
	var recs []struct {
		Link      string `json:"link"`
		Serial    string `json:"serial"`
		RevokedAt int64  `json:"revoked_at"`
	}
	if json.Unmarshal(raw, &recs) != nil {
		return ""
	}
	for _, r := range slices.Backward(recs) {
		if r.Link == link && r.RevokedAt == 0 {
			return r.Serial
		}
	}
	return ""
}

// crashRequest is a fresh certificate request (its key is thrown away).
func crashRequest() string {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), nil)
	der, _ := x509.CreateCertificateRequest(nil, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "crash"}}, k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

// ensureCrashRemote gives crashRemote a current certificate and records
// its serial.
func ensureCrashRemote() {
	if remoteSerial(crashRemote) == "" {
		dir, err := os.MkdirTemp("", "airctl-acc-*")
		if err != nil {
			panic(err)
		}
		defer os.RemoveAll(dir)
		f := filepath.Join(dir, "crca.csr")
		if err := os.WriteFile(f, []byte(crashRequest()), 0o644); err != nil {
			panic(err)
		}
		must("/usr/local/bin/airctl", "cert", "remote-cli", "issue", crashRemote, "--csr", f, "--yes")
	}
	crashRemoteFrom = remoteSerial(crashRemote)
}

func linkCAIssueFrame(state string) string {
	b, _ := json.Marshal(api.LinkCAIssue{CSR: crashRequest()})
	return rawPlan(state, crashRemote, api.Step{Intent: api.IntentLinkCAIssue, Target: "remote/" + crashRemote, Expect: crashRemoteFrom, Payload: b})
}

func linkCARevokeFrame(state string) string {
	return rawPlan(state, crashRemote, api.Step{Intent: api.IntentLinkCARevoke, Target: "remote/" + crashRemote, Expect: crashRemoteFrom})
}

// crashCTLFrom and crashCTLBundle are the CTL link's serial and bundle
// before a crashed linkca.issue on the target ctl.
var (
	crashCTLFrom   string
	crashCTLBundle []byte
)

// recordCTLLink records the CTL link's certificate before a crash frame.
func recordCTLLink() {
	crashCTLFrom = linkSerial(api.ChannelCTL)
	b, err := os.ReadFile(linkBundle)
	if err != nil {
		panic(err)
	}
	crashCTLBundle = b
}

func linkCAIssueCTLFrame(state string) string {
	return rawPlan(state, "crctllink", api.Step{Intent: api.IntentLinkCAIssue, Target: api.ChannelCTL, Expect: crashCTLFrom})
}
