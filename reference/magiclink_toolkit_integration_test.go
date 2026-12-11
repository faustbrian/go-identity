//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/delivery"
	"github.com/faustbrian/go-identity/reference"
)

const referenceMagicLinkToolkitRecipient = "registered@example.invalid"

type referenceMagicLinkToolkitFixture struct {
	binary   string
	mailbox  string
	origin   string
	fallback delivery.Sender
	queued   chan struct{}
}

func TestReferencePostgresMagicLinkToolkit(t *testing.T) {
	binary := os.Getenv("IDENTITYTEST_REFERENCE_MAGICLINK_BINARY")
	if binary == "" {
		t.Skip("no isolated external magic-link toolkit selected")
	}
	if !filepath.IsAbs(binary) {
		t.Fatal("external magic-link toolkit requires an absolute test binary path")
	}
	mailbox := filepath.Join(t.TempDir(), "mail")
	if err := os.Mkdir(mailbox, 0o700); err != nil {
		t.Fatal("cannot create the private delivery mailbox")
	}
	fixture := &referenceMagicLinkToolkitFixture{binary: binary, mailbox: mailbox, queued: make(chan struct{}, 1)}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, magicLinkToolkit: fixture}, false, true)
}

// Observe the original request's return only to schedule one test worker step.
// The wrapper neither reads nor changes the request or the native response.
func (s *referenceMagicLinkToolkitFixture) observe(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
		if r.Method == http.MethodPost && r.URL.Path == "/v1/magic-link/request" {
			select {
			case s.queued <- struct{}{}:
			default:
			}
		}
	})
}

// Capture the original native provider attempt in the normal mailbox shape.
// Other messages still go to the installed Reference fixture sender.
func (s *referenceMagicLinkToolkitFixture) Send(ctx context.Context, a delivery.Attempt) (delivery.DeliveryResult, error) {
	if a.Recipient != referenceMagicLinkToolkitRecipient || !strings.HasPrefix(a.Body, s.origin+"/magic#token=") {
		return s.fallback.Send(ctx, a)
	}
	if err := ctx.Err(); err != nil {
		return delivery.DeliveryResult{}, err
	}
	if a.Subject != "" || len(a.Body) > 4096 || !a.ValidUntil.After(time.Now()) {
		return delivery.DeliveryResult{}, errors.New("invalid native magic-link capture attempt")
	}
	file, err := os.CreateTemp(s.mailbox, ".capture-")
	if err != nil {
		return delivery.DeliveryResult{}, errors.New("cannot open isolated magic-link capture")
	}
	value := struct {
		Recipient  string    `json:"recipient"`
		Subject    string    `json:"subject"`
		Body       string    `json:"body"`
		ValidUntil time.Time `json:"validUntil"`
	}{a.Recipient, a.Subject, a.Body, a.ValidUntil}
	writeErr := json.NewEncoder(file).Encode(value)
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil || os.Rename(file.Name(), filepath.Join(s.mailbox, "magic-link.json")) != nil {
		return delivery.DeliveryResult{}, errors.New("cannot publish isolated magic-link capture")
	}
	return delivery.DeliveryResult{State: delivery.StateAccepted, ObservedAt: time.Now().UTC()}, nil
}

func (s *referenceMagicLinkToolkitFixture) prove(t *testing.T, ctx context.Context, f liveStores, server *httptest.Server, workers reference.WorkerSet) {
	t.Helper()
	var expectedUser string
	// The native fixture already registered and verified this account over
	// HTTPS. Read its committed ID only as the independent session oracle.
	if err := f.pool.Raw().QueryRow(ctx, `SELECT i.user_id FROM identity.identifiers i JOIN identity.users u USING(tenant_id,user_id)
 WHERE i.tenant_id=$1 AND i.kind='email' AND i.canonical_value=$2 AND i.verified AND u.status='active'`,
		otpTenant, referenceMagicLinkToolkitRecipient).Scan(&expectedUser); err != nil || expectedUser == "" || server.Certificate() == nil || server.URL != s.origin {
		t.Fatal("original verified loopback magic-link fixture unavailable")
	}
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	wire, err := json.Marshal(struct {
		Origin, Certificate, Recipient, Mailbox, CallbackURL, DeliveryEndpointURL, CookieName, ExpectedUserID, ExpectedTenantID string
	}{server.URL, string(certificate), referenceMagicLinkToolkitRecipient, s.mailbox, s.origin + "/magic/complete", s.origin + "/magic",
		"__Host-session", expectedUser, otpTenant})
	defer clear(wire)
	if err != nil || len(wire) > 16384 {
		t.Fatal("invalid isolated magic-link toolkit fixture envelope")
	}
	call, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	command := exec.CommandContext(call, s.binary, "-test.run=^TestReferenceMagicLinkSigninLoopback$", "-test.count=1", "-test.v")
	command.Env = append(os.Environ(), "IDENTITYTEST_REFERENCE_MAGICLINK_STDIN=1")
	command.Stdin = bytes.NewReader(wire)
	var output bytes.Buffer
	command.Stdout = &output
	if err := command.Start(); err != nil {
		t.Fatal("cannot start isolated magic-link toolkit consumer")
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	waited := false
	defer func() {
		if !waited {
			cancel()
			<-done
		}
		clear(output.Bytes())
	}()
	select {
	case <-s.queued:
	case <-done:
		waited = true
		t.Fatal("external consumer ended before the native magic-link request:", magicLinkToolkitFailure(output.Bytes()))
	case <-call.Done():
		t.Fatal("external consumer did not complete native magic-link request")
	}
	if processed, err := workers.ProcessDeliveryOne(call, 0); err != nil || !processed.Claimed {
		t.Fatal("selected native worker did not capture the original magic-link mail", err)
	}
	err = <-done
	waited = true
	if err != nil || !bytes.Contains(output.Bytes(), []byte("identitytest magic-link signin verified")) {
		t.Fatal("isolated external magic-link toolkit consumer failed:", magicLinkToolkitFailure(output.Bytes()))
	}
	t.Log("external verified HTTPS consumer passed: identitytest magic-link signin verified")
}

func magicLinkToolkitFailure(output []byte) string {
	// Do not forward child stdout: expose only known, sanitized diagnostics.
	for _, stage := range []string{
		"invalid isolated Reference magic-link fixture input", "invalid Reference loopback trust",
		"cannot open isolated Reference delivery capture", "identitytest: magic-link preauth denied",
		"identitytest: magic-link preauth invalid", "identitytest: magic-link request denied",
		"identitytest: magic-link request invalid", "identitytest: password login transport failed",
		"invalid input", "context deadline exceeded", "real Reference magic-link signin did not commit the exact ordinary session",
		"cannot adopt original strict Reference magic-link session cookie", "real Reference did not authenticate the exact issued magic-link session and expected principal",
	} {
		if bytes.Contains(output, []byte(stage)) {
			return stage
		}
	}
	return "unclassified child failure"
}
