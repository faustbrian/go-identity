//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// referenceAdminSigninContinuation transfers original password challenge
// custody to one external consumer. It carries no administrator session: only
// genuine native password/TOTP completion in the child can obtain that cookie.
type referenceAdminSigninContinuation struct {
	Response                                                 *http.Response
	FlowCookies                                              []*http.Cookie
	CommandID, PreAuthID, ChallengeID, FactorID, Token, Code string
	NextCode                                                 string
}

type referenceExternalAdminContinuation struct {
	Origin, Certificate, CommandID, PreAuthID, ChallengeID, FactorID, Token, Code string
	FlowCookies                                                                   []string
}

// Test-only subprocess bridge; Reference does not import identitytest. Missing
// selection leaves the ordinary native administrator-list fixture unchanged.
func assertExternalAdminSessionInventory(t *testing.T, ctx context.Context, challenge referenceAdminSigninContinuation, origin string, target, foreign identity.UserID, expectedSessionIDs []string) {
	t.Helper()
	binary := os.Getenv("IDENTITYTEST_REFERENCE_ADMIN_SESSION_INVENTORY_BINARY")
	if binary == "" {
		return
	}
	if target == "" || foreign == "" || target == foreign || len(expectedSessionIDs) != 2 || expectedSessionIDs[0] == "" || expectedSessionIDs[0] >= expectedSessionIDs[1] {
		t.Fatal("invalid external administrator inventory target selection")
	}
	input := struct {
		referenceExternalAdminContinuation
		TargetSubjectID, ForeignSubjectID string
		ExpectedSessionIDs                []string
	}{captureExternalAdminContinuation(t, challenge, origin), string(target), string(foreign), expectedSessionIDs}
	runExternalAdminConsumer(t, ctx, binary, input, "TestReferenceAdminSessionInventoryLoopback", "IDENTITYTEST_REFERENCE_ADMIN_SESSION_INVENTORY_STDIN",
		"identitytest admin session inventory verified", "reference_admin_session_inventory_test.go:")
}

func captureExternalAdminContinuation(t *testing.T, challenge referenceAdminSigninContinuation, origin string) referenceExternalAdminContinuation {
	t.Helper()
	if !referenceAdminInventoryLoopbackOrigin(origin) ||
		challenge.CommandID == "" || challenge.PreAuthID == "" || challenge.ChallengeID == "" || challenge.FactorID == "" || challenge.Token == "" || challenge.Code == "" ||
		len(challenge.FlowCookies) == 0 || len(challenge.FlowCookies) > 16 {
		t.Fatal("invalid external administrator continuation selection")
	}
	response := challenge.Response
	if response == nil || response.StatusCode != http.StatusOK || response.Request == nil || response.Request.URL == nil ||
		response.Request.Method != http.MethodPost || response.Request.URL.String() != origin+"/v1/password/signin" ||
		response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 || len(response.TLS.PeerCertificates) == 0 || response.TLS.PeerCertificates[0] == nil ||
		len(response.Header.Values("X-MFA-Token")) != 1 || response.Header.Get("X-MFA-Token") != challenge.Token || len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 {
		t.Fatal("external administrator consumer requires the original verified HTTPS password challenge")
	}
	certificate := response.TLS.PeerCertificates[0]
	if len(certificate.Raw) == 0 || certificate.VerifyHostname("127.0.0.1") != nil {
		t.Fatal("external administrator consumer requires the verified loopback peer certificate")
	}
	flowCookies := make([]string, len(challenge.FlowCookies))
	names := make(map[string]bool, len(flowCookies))
	for i, cookie := range challenge.FlowCookies {
		if cookie == nil || cookie.Raw == "" || len(cookie.Raw) > 9216 {
			t.Fatal("external administrator consumer requires original raw flow cookie lines")
		}
		original, err := http.ParseSetCookie(cookie.Raw)
		if err != nil || original.Name != cookie.Name || original.Value != cookie.Value || original.Value == "" || !original.Secure || original.Domain != "" || names[original.Name] {
			t.Fatal("external administrator consumer lost original flow cookie custody")
		}
		names[original.Name] = true
		flowCookies[i] = cookie.Raw
	}
	// This is the child consumer's exact private input, not a credential file or
	// a synthesized signin response. Only the certificate is derived from TLS.
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})
	return referenceExternalAdminContinuation{
		Origin: origin, Certificate: string(certificatePEM),
		CommandID: challenge.CommandID, PreAuthID: challenge.PreAuthID, ChallengeID: challenge.ChallengeID,
		FactorID: challenge.FactorID, Token: challenge.Token, Code: challenge.Code, FlowCookies: flowCookies,
	}
}

func runExternalAdminConsumer(t *testing.T, ctx context.Context, binary string, input any, selector, stdinEnv, marker, source string) {
	t.Helper()
	if !filepath.IsAbs(binary) || ctx == nil {
		t.Fatal("invalid external administrator consumer selection")
	}
	wire, err := json.Marshal(input)
	defer clear(wire)
	if err != nil || len(wire) > 32768 {
		t.Fatal("invalid private administrator continuation envelope")
	}
	// Leave one second for exec's bounded pipe shutdown inside the 20-second
	// fixture budget; an earlier native context deadline still wins.
	bounded, cancel := context.WithTimeout(ctx, 19*time.Second)
	defer cancel()
	command := exec.CommandContext(bounded, binary, "-test.run=^"+selector+"$", "-test.count=1", "-test.v")
	command.WaitDelay = time.Second
	command.Env = append(os.Environ(), stdinEnv+"=1")
	command.Stdin = bytes.NewReader(wire)
	var output referenceAdminInventoryOutput
	defer clear(output.data[:])
	command.Stdout = &output
	command.Stderr = io.Discard
	err = command.Run()
	failure := ""
	switch {
	case bounded.Err() != nil:
		failure = "deadline"
	case err != nil:
		failure = "process"
	case output.overflow:
		failure = "output_limit"
	case !bytes.Contains(output.data[:output.length], []byte(marker)):
		failure = "missing_marker"
	}
	if failure != "" {
		// Subprocess errors and captured output may retain private continuation
		// or response data. Report only the fixed classification and, when
		// present, the child assertion's numeric source line.
		if _, location, found := bytes.Cut(output.data[:output.length], []byte(source)); found {
			if digits, _, found := bytes.Cut(location, []byte(":")); found && len(digits) <= 4 {
				if line, err := strconv.Atoi(string(digits)); err == nil && line > 0 {
					assertion, _, _ := bytes.Cut(location, []byte("\n"))
					if _, suffix, found := bytes.Cut(assertion, []byte("(HTTP ")); found && len(suffix) >= 3 {
						if status, err := strconv.Atoi(string(suffix[:3])); err == nil && status >= 100 && status <= 599 {
							t.Fatalf("isolated external administrator consumer failed: %s (child assertion line %d, HTTP %d)", failure, line, status)
						}
					}
					t.Fatalf("isolated external administrator consumer failed: %s (child assertion line %d)", failure, line)
				}
			}
		}
		t.Fatal("isolated external administrator consumer failed:", failure)
	}
	t.Log("external verified HTTPS consumer passed:", marker)
}

func referenceAdminInventoryLoopbackOrigin(text string) bool {
	if len(text) > 256 {
		return false
	}
	origin, err := url.Parse(text)
	if err != nil || origin.Scheme != "https" || origin.User != nil || origin.Hostname() != "127.0.0.1" || origin.Path != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" || origin.Opaque != "" {
		return false
	}
	port, err := strconv.Atoi(origin.Port())
	return err == nil && port > 0 && port <= 65535 && origin.Host == "127.0.0.1:"+strconv.Itoa(port) && origin.String() == text
}

// Stdout has one exec copy owner. Keep its finite marker in memory, discard
// excess output without blocking child shutdown, and never publish raw bytes.
type referenceAdminInventoryOutput struct {
	data     [32768]byte
	length   int
	overflow bool
}

func (o *referenceAdminInventoryOutput) Write(data []byte) (int, error) {
	copied := copy(o.data[o.length:], data)
	o.length += copied
	o.overflow = o.overflow || copied != len(data)
	return len(data), nil
}
