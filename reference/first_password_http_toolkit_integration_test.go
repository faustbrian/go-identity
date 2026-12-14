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
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
)

func TestReferencePostgresFirstPasswordHTTPToolkit(t *testing.T) {
	binary := os.Getenv("IDENTITYTEST_REFERENCE_FIRST_PASSWORD_BINARY")
	if binary == "" {
		t.Skip("no isolated first-password toolkit selected")
	}
	if !filepath.IsAbs(binary) {
		t.Fatal("first-password toolkit requires an absolute isolated test binary")
	}
	var screens *atomic.Int32
	fixture := &referenceFirstPasswordSourceFixture{
		configure: func(t *testing.T, c *reference.StoreConfiguration, _ *reference.ReferenceDependencies) {
			screens = configureReferenceFirstPassword(t, c)
			c.HTTPFirstPassword = &reference.HTTPFirstPasswordConfiguration{RateNamespace: "reference-first-password-http-toolkit", RateKey: [32]byte{0x76}}
		},
		afterSigninHTTP: func(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, messages <-chan string, source referenceFirstPasswordSource, client *http.Client, base string) {
			proveReferenceFirstPasswordHTTPToolkit(t, ctx, binary, f, features, workers, messages, source, client, base, screens)
		},
	}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, firstPasswordSource: fixture}, false, true, false, false, true, false)
	if !fixture.proven {
		t.Fatal("first-password toolkit did not reach the genuine original Email OTP source")
	}
}

func proveReferenceFirstPasswordHTTPToolkit(t *testing.T, ctx context.Context, binary string, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, messages <-chan string, source referenceFirstPasswordSource, client *http.Client, base string, screens *atomic.Int32) {
	t.Helper()
	if !referenceAdminInventoryLoopbackOrigin(base) || screens == nil || screens.Load() != 0 {
		t.Fatal("first-password toolkit requires the original unscreened verified loopback graph")
	}
	owner, err := features.FirstPassword()
	if err != nil || owner == nil {
		t.Fatal("selected native first-password owner unavailable")
	}
	firstPasswordAssertMaterial(t, ctx, f, source.user, false)
	originalSession := firstPasswordOriginalSessionSnapshot(t, ctx, f, source)
	destination, err := otp.NewDestinationInput("passwordless-new@example.invalid")
	if err != nil {
		t.Fatal("original first-password destination unavailable")
	}
	sendKey, err := identity.NewIdempotencyKey([]byte("reference-toolkit-first-password-step-up"))
	if err != nil {
		t.Fatal("original first-password Send key unavailable")
	}
	sent, err := owner.Send(ctx, otp.SendRequest{TenantID: otpTenant, UserID: source.user, Caller: source.caller, Flow: source.flow,
		Channel: otp.ChannelEmail, Destination: destination, Purpose: otp.PurposeStepUp, TargetID: "password",
		IdempotencyKey: sendKey, Network: "127.0.0.1", Device: "reference-first-password"})
	if err != nil || sent.Outcome != identity.CommitOutcomeCommitted || screens.Load() != 0 {
		t.Fatal("native original Email OTP source did not commit first-password step-up")
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal("native worker did not deliver original first-password step-up")
	}
	var code string
	select {
	case code = <-messages:
	case <-ctx.Done():
		t.Fatal("native sender did not receive original first-password step-up")
	}
	const candidate = "synthetic-http-first-password-toolkit"
	const requestKey = "reference-toolkit-first-password-set"
	body := map[string]string{"sendCommandID": string(sent.CommandID), "code": code, "newPassword": candidate}
	originalAttempt := firstPasswordKeyedAttempt(t, ctx, f, sent.CommandID)
	response, denied := invokeReferenceFirstPasswordHTTPS(t, ctx, client, base, "", requestKey,
		&http.Cookie{Name: "__Host-identity_session", Value: source.bearer}, body)
	if response.StatusCode != http.StatusBadRequest || denied.Set || denied.CommandID != "" || screens.Load() != 0 ||
		firstPasswordKeyedAttempt(t, ctx, f, sent.CommandID) != originalAttempt || response.TLS == nil ||
		len(response.TLS.VerifiedChains) == 0 || len(response.TLS.PeerCertificates) == 0 {
		t.Fatal("cookie-only first-password denial reached native work or lost original verified TLS")
	}
	firstPasswordAssertMaterial(t, ctx, f, source.user, false)
	// This is the actual peer certificate from the already-verified native
	// HTTPS response, not a new trust identity or unchecked endpoint probe.
	certificate := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: response.TLS.PeerCertificates[0].Raw}))
	input := referenceFirstPasswordToolkitInput{Origin: base, Certificate: certificate, Bearer: source.bearer,
		SendCommandID: string(sent.CommandID), Code: code, NewPassword: candidate, RequestKey: requestKey}
	out := runReferenceFirstPasswordToolkit(t, ctx, binary, input)
	firstPasswordAssertMaterial(t, ctx, f, source.user, true)
	attempt := firstPasswordKeyedAttempt(t, ctx, f, sent.CommandID)
	verifier := firstPasswordKeyedVerifier(t, ctx, f, source.user, true)
	if attempt.used != 1 || attempt.failed != 0 || attempt.state != "finalized" || screens.Load() != 1 ||
		firstPasswordOriginalSessionSnapshot(t, ctx, f, source) != originalSession {
		t.Fatal("external first-password Set/repeat changed original OTP accounting, material, screening or source session")
	}
	// The native parent repeats the same original after the child has exited.
	// Its result must identify the child's real durable command, not a receipt
	// invented by the child or an independent request that merely also succeeded.
	response, replay := invokeReferenceFirstPasswordHTTPS(t, ctx, client, base, source.bearer, requestKey, nil, body)
	if response.StatusCode != http.StatusOK || replay != out || screens.Load() != 1 ||
		firstPasswordKeyedAttempt(t, ctx, f, sent.CommandID) != attempt || firstPasswordKeyedVerifier(t, ctx, f, source.user, true) != verifier ||
		firstPasswordOriginalSessionSnapshot(t, ctx, f, source) != originalSession {
		t.Fatal("native post-child original-key replay changed the original committed receipt or repeated effects")
	}
	token, err := session.ParseToken(source.bearer)
	if err != nil {
		t.Fatal("original source bearer unavailable after first-password commit")
	}
	credential, err := session.NewCredential(session.CredentialBearer, token)
	if err != nil {
		t.Fatal("original source credential unavailable after first-password commit")
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal("native source session reader unavailable")
	}
	read, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !read.Authenticated || !sameReferenceFirstPasswordSourceSession(read.Session, source.session) {
		t.Fatal("first-password toolkit revoked, replaced or changed original Email OTP source authority")
	}
	secret, err := primitive.NewSecret([]byte(candidate))
	if err != nil {
		t.Fatal("native first-password candidate unavailable for authenticated use")
	}
	defer secret.Destroy()
	firstPasswordProvePasswordSignin(t, ctx, f, features, firstPasswordNativeEvaluation(t, f), source.user, secret)
}

type referenceFirstPasswordToolkitInput struct {
	Origin, Certificate, Bearer, SendCommandID, Code, NewPassword, RequestKey string
}

func runReferenceFirstPasswordToolkit(t *testing.T, ctx context.Context, binary string, input referenceFirstPasswordToolkitInput) passwordhttp.FirstPasswordResponse {
	t.Helper()
	wire, err := json.Marshal(input)
	defer clear(wire)
	if err != nil || len(wire) > 32768 {
		t.Fatal("invalid bounded private first-password fixture input")
	}
	bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	child := exec.CommandContext(bounded, binary, "-test.run=^TestReferenceFirstPasswordLoopback$", "-test.count=1", "-test.timeout=18s", "-test.v")
	child.Env = []string{"IDENTITYTEST_REFERENCE_FIRST_PASSWORD_STDIN=1"}
	child.Stdin = bytes.NewReader(wire)
	child.Stderr = io.Discard
	child.WaitDelay = time.Second
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal("cannot open bounded first-password child output")
	}
	defer stdout.Close()
	if err := child.Start(); err != nil {
		t.Fatal("cannot start isolated first-password child")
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
		t.Fatal("isolated first-password child did not complete successfully within bounds")
	}
	for _, value := range []string{input.Bearer, input.Code, input.NewPassword, input.RequestKey, input.SendCommandID} {
		if value == "" || bytes.Contains(output, []byte(value)) {
			t.Fatal("first-password child output disclosed original private input custody")
		}
	}
	var payload []byte
	for line := range bytes.Lines(output) {
		encoded, ok := bytes.CutPrefix(bytes.TrimSpace(line), []byte("identitytest first password committed "))
		if !ok {
			continue
		}
		if payload != nil || len(encoded) > base64.RawStdEncoding.EncodedLen(1024) {
			t.Fatal("ambiguous or oversized first-password child receipt")
		}
		payload, err = base64.RawStdEncoding.Strict().DecodeString(string(encoded))
		if err != nil || len(payload) == 0 {
			t.Fatal("invalid first-password child receipt encoding")
		}
	}
	defer clear(payload)
	var result passwordhttp.FirstPasswordResponse
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&result) != nil || decoder.Decode(new(any)) != io.EOF || !result.Set || result.CommitOutcome != "committed" ||
		result.CredentialVersion != 1 || result.Error != "" || string(result.CommandID) == input.SendCommandID {
		t.Fatal("first-password child omitted its exact secret-free version-one receipt")
	}
	if _, err := identity.ParseCommandID(string(result.CommandID)); err != nil {
		t.Fatal("first-password child receipt omitted a canonical original command")
	}
	canonical, err := json.Marshal(result)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, payload) {
		t.Fatal("first-password child returned noncanonical or unexpected receipt data")
	}
	for _, value := range []string{input.Bearer, input.Code, input.NewPassword, input.RequestKey, input.SendCommandID} {
		if bytes.Contains(payload, []byte(value)) {
			t.Fatal("first-password child receipt disclosed private fixture input")
		}
	}
	return result
}
