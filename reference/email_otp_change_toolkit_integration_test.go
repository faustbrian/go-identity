//go:build integration

package reference_test

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	"github.com/faustbrian/go-identity/reference"
)

const emailOTPChangeToolkitMode = "otp-change-reference-https-toolkit"
const emailOTPChangeToolkitBinary = "IDENTITYTEST_REFERENCE_EMAIL_OTP_CHANGE_BINARY"

func TestReferencePostgresEmailOTPChangeToolkit(t *testing.T) {
	if os.Getenv(emailOTPChangeToolkitBinary) == "" {
		t.Skip("no isolated email OTP change toolkit selected")
	}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, emailManagementChange: true, emailChangeCase: emailOTPChangeToolkitMode,
	})
}

type emailOTPChangeToolkitFixture struct {
	Origin, Certificate, SessionCookie, DeviceCookie, CSRF, FlowID, OriginCommandID, AddressID, SendKey string
}

func proveReferenceEmailOTPChangeToolkit(t *testing.T, ctx context.Context, f liveStores,
	options referenceEmailChangeOptions, workers reference.WorkerSet, messages <-chan string,
	user identity.UserID, original passwordpg.EmailManagementRequest, cookies []*http.Cookie,
	device *http.Cookie, csrf, flowID, oldID string,
) {
	t.Helper()
	selected := options.httpChange
	binary := os.Getenv(emailOTPChangeToolkitBinary)
	if selected == nil || selected.network == nil || device == nil || !filepath.IsAbs(binary) ||
		selected.origin != selected.network.URL || !referenceAdminInventoryLoopbackOrigin(selected.origin) || selected.network.Certificate() == nil {
		t.Fatal("external email change consumer requires the original verified loopback graph")
	}
	var sessionCookie string
	for _, candidate := range cookies {
		if candidate.Name == "__Host-session" {
			sessionCookie = candidate.String()
		}
	}
	if sessionCookie == "" || !options.readSession(cookies) {
		t.Fatal("external email change consumer requires the live original session")
	}
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: selected.network.Certificate().Raw})
	input := emailOTPChangeToolkitFixture{
		Origin: selected.origin, Certificate: string(certificate), SessionCookie: sessionCookie, DeviceCookie: device.String(),
		CSRF: csrf, FlowID: flowID, OriginCommandID: string(original.Primary.CommandID), AddressID: string(original.Primary.AddressID),
		SendKey: "reference-primary-email-otp-toolkit",
	}
	command := runReferenceEmailOTPChangeChild(t, ctx, binary, input, func(ctx context.Context, command string) string {
		return captureReferenceEmailOTPChangeToolkit(t, ctx, f, options, workers, messages, original, command)
	})
	if options.readSession(cookies) {
		t.Fatal("external primary change preserved the live pre-confirm session")
	}
	var newPrimary, oldPrimary bool
	var used, failed int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 EXISTS (SELECT 1 FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND identifier_id=$3 AND verified AND is_primary),
 EXISTS (SELECT 1 FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND identifier_id=$4 AND is_primary),
 c.used_attempts, c.failed_attempts FROM otp_store.challenges c WHERE c.tenant_id=$1 AND c.challenge_id=$5`,
		otpTenant, string(user), string(original.Primary.AddressID), oldID, command).Scan(&newPrimary, &oldPrimary, &used, &failed); err != nil ||
		!newPrimary || oldPrimary || used != 1 || failed != 0 {
		t.Fatal("email OTP change did not establish the exact new primary with one successful attempt", err)
	}
}

func runReferenceEmailOTPChangeChild(t *testing.T, ctx context.Context, binary string, input emailOTPChangeToolkitFixture, capture func(context.Context, string) string) string {
	t.Helper()
	call, cancel := context.WithTimeout(ctx, 22*time.Second)
	defer cancel()
	child := exec.CommandContext(call, binary, "-test.run=^TestReferenceEmailOTPChangeLoopback$", "-test.count=1", "-test.timeout=20s", "-test.v")
	child.Env = []string{"IDENTITYTEST_REFERENCE_EMAIL_OTP_CHANGE_STDIN=1"}
	child.Stderr = io.Discard
	child.WaitDelay = time.Second
	stdin, err := child.StdinPipe()
	if err != nil {
		t.Fatal("open private email change fixture input")
	}
	defer stdin.Close()
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal("open bounded email change fixture output")
	}
	defer stdout.Close()
	if err := child.Start(); err != nil {
		t.Fatal("start isolated email change consumer")
	}
	waited := false
	defer func() {
		if !waited {
			cancel()
			_ = child.Wait()
		}
	}()
	encoder := json.NewEncoder(stdin)
	if err := encoder.Encode(input); err != nil {
		t.Fatal("send private email change fixture")
	}
	output := &io.LimitedReader{R: stdout, N: 32769}
	scanner := bufio.NewScanner(output)
	scanner.Buffer(make([]byte, 1024), 4096)
	var command string
	var assertionLine int
	verified := false
	for scanner.Scan() {
		line := scanner.Text()
		if location, ok := strings.CutPrefix(strings.TrimSpace(line), "reference_email_otp_change_test.go:"); ok {
			digits, _, bounded := strings.Cut(location, ": ")
			if bounded && len(digits) <= 4 {
				assertionLine, _ = strconv.Atoi(digits)
			}
		}
		if sent, ok := strings.CutPrefix(line, "IDENTITYTEST_EMAIL_OTP_CHANGE_CAPTURE "); ok {
			if command != "" || verified {
				t.Fatal("unexpected repeated email OTP capture request")
			}
			command = sent
			if err := encoder.Encode(struct{ Code string }{Code: capture(call, sent)}); err != nil || stdin.Close() != nil {
				t.Fatal("send only the original delivered code to the isolated consumer")
			}
		}
		if strings.HasSuffix(line, ": identitytest primary-email OTP change verified") {
			if command == "" || verified {
				t.Fatal("unexpected email change success marker")
			}
			verified = true
		}
	}
	if scanner.Err() != nil || output.N == 0 {
		t.Fatal("isolated email change consumer exceeded output bounds")
	}
	err = child.Wait()
	waited = true
	if err != nil || !verified {
		t.Fatalf("isolated consumer did not verify native email OTP change (child assertion line %d)", assertionLine)
	}
	return command
}

func captureReferenceEmailOTPChangeToolkit(t *testing.T, ctx context.Context, f liveStores, options referenceEmailChangeOptions,
	workers reference.WorkerSet, messages <-chan string, original passwordpg.EmailManagementRequest, command string,
) string {
	t.Helper()
	key, err := base64.RawURLEncoding.Strict().DecodeString(command)
	if err != nil || len(key) != 16 {
		t.Fatal("invalid original email OTP Send command reference")
	}
	var issued bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM otp_store.challenges
 WHERE tenant_id=$1 AND challenge_id=$2 AND issue_command_id=$3 AND purpose='email-change' AND state='issued')`,
		otpTenant, command, key).Scan(&issued); err != nil || !issued {
		t.Fatal("accepted Send did not retain the native email change challenge")
	}
	if result, err := workers.ProcessDeliveryOne(ctx, 0); err != nil || !result.Claimed {
		t.Fatal("native mail worker did not claim the original change code")
	}
	select {
	case code, ok := <-messages:
		if !ok || len(code) != 6 || strings.Trim(code, "0123456789") != "" {
			t.Fatal("invalid private email change code capture")
		}
		assertEmailChangeOTPRecipient(t, ctx, options.deliveries, code, string(original.Address), "")
		return code
	case <-ctx.Done():
		t.Fatal("original private email change code was not delivered")
		return ""
	}
}
