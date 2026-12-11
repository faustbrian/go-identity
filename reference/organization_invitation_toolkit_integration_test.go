//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

const referenceInvitationToolkitBinaryEnv = "IDENTITYTEST_REFERENCE_INVITATION_RECIPIENT_BINARY"

type referenceInvitationToolkit struct {
	binary      string
	certificate *x509.Certificate
}

func TestReferencePostgresOrganizationInvitationRecipientToolkit(t *testing.T) {
	if binary := os.Getenv(referenceInvitationToolkitBinaryEnv); binary == "" {
		t.Skip("no isolated invitation recipient toolkit selected")
	} else if !filepath.IsAbs(binary) {
		t.Fatal("external invitation recipient toolkit requires an absolute test binary path")
	}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{organization: true, postgresBaseline: true})
}

func (s referenceInvitationToolkit) accept(t *testing.T, ctx context.Context, origin, bearer, token string, commandID identity.CommandID, orgID, invitationID string, orgVersion, invitationVersion uint64) (int, []byte) {
	t.Helper()
	if s.certificate == nil || !filepath.IsAbs(s.binary) {
		t.Fatal("external invitation recipient test requires the native TLS fixture and an absolute binary path")
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.certificate.Raw})
	wire, err := json.Marshal(struct {
		Origin, Certificate, Bearer, OrganizationID, InvitationID, Token string
		CommandID                                                        identity.CommandID
		OrganizationVersion, InvitationVersion                           uint64
	}{origin, string(cert), bearer, orgID, invitationID, token, commandID, orgVersion, invitationVersion})
	defer clear(wire)
	if err != nil || len(wire) > 16384 {
		t.Fatal("invalid isolated invitation recipient envelope")
	}
	call, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	child := exec.CommandContext(call, s.binary, "-test.run=^TestReferenceInvitationRecipientLoopback$", "-test.count=1", "-test.v")
	child.Env = append(os.Environ(), "IDENTITYTEST_REFERENCE_INVITATION_RECIPIENT_STDIN=1")
	child.Stdin = bytes.NewReader(wire)
	output, err := child.Output()
	defer clear(output)
	if err != nil || len(output) > 32768 {
		t.Fatal("isolated invitation recipient consumer did not complete successfully")
	}
	var receipt []byte
	for line := range bytes.Lines(output) {
		encoded, ok := bytes.CutPrefix(bytes.TrimSpace(line), []byte("identitytest invitation accepted "))
		if !ok {
			continue
		}
		if receipt != nil || len(encoded) > base64.RawStdEncoding.EncodedLen(16384) {
			t.Fatal("invalid isolated invitation recipient receipt frame")
		}
		receipt, err = base64.RawStdEncoding.Strict().AppendDecode(nil, encoded)
		if err != nil || bytes.Contains(receipt, []byte(bearer)) || bytes.Contains(receipt, []byte(token)) {
			t.Fatal("invalid isolated invitation recipient receipt custody")
		}
	}
	if len(receipt) == 0 {
		t.Fatal("isolated invitation recipient consumer did not return an original receipt")
	}
	t.Log("external verified HTTPS consumer listed and accepted the invitation")
	return http.StatusOK, receipt
}
