//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	primitive "github.com/faustbrian/go-password/v2"
)

func TestReferencePostgresOAuthFirstPasswordHTTPToolkit(t *testing.T) {
	binary := os.Getenv("IDENTITYTEST_REFERENCE_OAUTH_FIRST_PASSWORD_BINARY")
	if binary == "" {
		t.Skip("no isolated OAuth first-password toolkit selected")
	}
	if !filepath.IsAbs(binary) {
		t.Fatal("OAuth first-password toolkit requires an absolute isolated test binary")
	}
	fixture := &referenceOAuthFirstPasswordFixture{selected: true, https: true, toolkitBinary: binary}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true,
		oauthFirstPassword: fixture,
	}, true)
	if !fixture.proven {
		t.Fatal("OAuth first-password toolkit did not reach its genuine original browser and proof")
	}
}

// The parent supplies its already-genuine browser and committed proof exactly
// where the native graph would first Set. This helper borrows them for a child
// process; it never creates authority or renews the proof, synchronizer or key.
func proveReferenceOAuthFirstPasswordHTTPToolkit(t *testing.T, ctx context.Context, binary string, client *http.Client, endpoint, origin string, cookie *http.Cookie, synchronizer string, proofID auth.ProofID, candidate primitive.Secret, requestKey string) passwordhttp.FirstPasswordResponse {
	t.Helper()
	if !filepath.IsAbs(binary) || !referenceAdminInventoryLoopbackOrigin(endpoint) || endpoint != origin || cookie == nil || synchronizer == "" || proofID == "" {
		t.Fatal("OAuth first-password toolkit requires original browser custody and the exact verified loopback origin")
	}
	var result passwordhttp.FirstPasswordResponse
	err := candidate.Use(func(raw []byte) error {
		// A no-CSRF denial obtains only the existing verified peer certificate;
		// it must not disclose a command or reach native password creation.
		response, denied := invokeReferenceOAuthFirstPasswordHTTPS(t, ctx, client, endpoint, origin, cookie, "", proofID, string(raw), requestKey)
		if response.StatusCode != http.StatusForbidden || denied != (passwordhttp.FirstPasswordResponse{CommitOutcome: "none", Error: "origin_or_csrf_denied"}) ||
			response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || len(response.TLS.PeerCertificates) == 0 {
			t.Fatal("OAuth first-password trust capture changed the original denied native outcome")
		}
		certificate := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: response.TLS.PeerCertificates[0].Raw}))
		input := referenceOAuthFirstPasswordToolkitInput{Origin: origin, Certificate: certificate, Cookie: cookie,
			CSRF: synchronizer, ProofID: string(proofID), NewPassword: string(raw), RequestKey: requestKey}
		result = runReferenceOAuthFirstPasswordToolkit(t, ctx, binary, input)
		return nil
	})
	if err != nil {
		t.Fatal("original typed OAuth first-password candidate unavailable")
	}
	return result
}

type referenceOAuthFirstPasswordToolkitInput struct {
	Origin, Certificate, CSRF, ProofID, NewPassword, RequestKey string
	Cookie                                                      *http.Cookie
}

func runReferenceOAuthFirstPasswordToolkit(t *testing.T, ctx context.Context, binary string, input referenceOAuthFirstPasswordToolkitInput) passwordhttp.FirstPasswordResponse {
	t.Helper()
	wire, err := json.Marshal(input)
	defer clear(wire)
	if err != nil || len(wire) > 32768 || input.Cookie == nil {
		t.Fatal("invalid bounded private OAuth first-password fixture input")
	}
	bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	child := exec.CommandContext(bounded, binary, "-test.run=^TestReferenceOAuthFirstPasswordLoopback$", "-test.count=1", "-test.timeout=18s", "-test.v")
	child.Env = []string{"IDENTITYTEST_REFERENCE_OAUTH_FIRST_PASSWORD_STDIN=1"}
	child.Stdin = bytes.NewReader(wire)
	child.Stderr = io.Discard
	child.WaitDelay = time.Second
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal("cannot open bounded OAuth first-password child output")
	}
	defer stdout.Close()
	if err := child.Start(); err != nil {
		t.Fatal("cannot start isolated OAuth first-password child")
	}
	waited := false
	defer func() {
		if !waited {
			cancel()
			_ = child.Wait()
		}
	}()
	const outputLimit = 32 << 10
	output, readErr := io.ReadAll(io.LimitReader(stdout, outputLimit+1))
	defer clear(output)
	if readErr != nil || len(output) > outputLimit {
		cancel()
	}
	waitErr := child.Wait()
	waited = true
	if waitErr != nil || readErr != nil || len(output) > outputLimit {
		t.Fatal("isolated OAuth first-password child did not complete successfully within bounds")
	}
	private := []string{input.Cookie.Value, input.CSRF, input.ProofID, input.NewPassword, input.RequestKey}
	for _, value := range private {
		if value == "" || bytes.Contains(output, []byte(value)) {
			t.Fatal("OAuth first-password child output disclosed original private input custody")
		}
	}
	var payload []byte
	for line := range bytes.Lines(output) {
		encoded, ok := bytes.CutPrefix(bytes.TrimSpace(line), []byte("identitytest oauth first password committed "))
		if !ok {
			continue
		}
		if payload != nil || len(encoded) > base64.RawStdEncoding.EncodedLen(1024) {
			t.Fatal("ambiguous or oversized OAuth first-password child receipt")
		}
		payload, err = base64.RawStdEncoding.Strict().DecodeString(string(encoded))
		if err != nil || len(payload) == 0 {
			t.Fatal("invalid OAuth first-password child receipt encoding")
		}
	}
	defer clear(payload)
	var result passwordhttp.FirstPasswordResponse
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&result) != nil || decoder.Decode(new(any)) != io.EOF || !result.Set || result.CommitOutcome != "committed" ||
		result.CredentialVersion != 1 || result.Error != "" || string(result.CommandID) == input.ProofID {
		t.Fatal("OAuth first-password child omitted its exact secret-free version-one receipt")
	}
	if _, err := identity.ParseCommandID(string(result.CommandID)); err != nil {
		t.Fatal("OAuth first-password child receipt omitted a canonical original command")
	}
	canonical, err := json.Marshal(result)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, payload) {
		t.Fatal("OAuth first-password child returned noncanonical or unexpected receipt data")
	}
	for _, value := range private {
		if bytes.Contains(payload, []byte(value)) {
			t.Fatal("OAuth first-password child receipt disclosed private fixture input")
		}
	}
	return result
}
