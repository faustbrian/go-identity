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
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresPhoneOTPSigninToolkit(t *testing.T) {
	binary := os.Getenv("IDENTITYTEST_REFERENCE_PHONE_OTP_LOGIN_BINARY")
	if binary == "" {
		t.Skip("no isolated phone OTP toolkit selected")
	}
	for _, mode := range []string{"browser", "persistent"} {
		t.Run(mode, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, phoneEnrollment: true, phoneOTP: mode, phoneOTPToolkit: binary,
			}, true)
		})
	}
}

func proveReferencePhoneOTPToolkit(t *testing.T, ctx context.Context, binary string, server *httptest.Server,
	f liveStores, workers reference.WorkerSet, messages <-chan string, cookie http.Cookie, user identity.UserID, remember bool,
) {
	t.Helper()
	if !filepath.IsAbs(binary) || server == nil || server.Certificate() == nil || !referenceAdminInventoryLoopbackOrigin(server.URL) || user == "" {
		t.Fatal("external phone OTP consumer requires the original verified loopback graph")
	}
	select {
	case <-messages:
		t.Fatal("unexpected prior SMS in the isolated phone OTP capture")
	default:
	}
	input := struct {
		Origin, Certificate, PhoneNumber, CookieName, TenantID, UserID, SendKey string
		Remember                                                                bool
		SameSite                                                                int
	}{
		Origin: server.URL, Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})),
		PhoneNumber: "+12025550123", CookieName: cookie.Name, TenantID: otpTenant, UserID: string(user),
		SendKey: "reference-phone-otp-toolkit", Remember: remember, SameSite: int(cookie.SameSite),
	}
	call, cancel := context.WithTimeout(ctx, 22*time.Second)
	defer cancel()
	child := exec.CommandContext(call, binary, "-test.run=^TestReferencePhoneOTPLoginLoopback$", "-test.count=1", "-test.timeout=20s", "-test.v")
	child.Env = []string{"IDENTITYTEST_REFERENCE_PHONE_OTP_LOGIN_STDIN=1"}
	child.Stderr = io.Discard
	child.WaitDelay = time.Second
	stdin, err := child.StdinPipe()
	if err != nil {
		t.Fatal("open private phone OTP fixture input")
	}
	defer stdin.Close()
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal("open bounded phone OTP fixture output")
	}
	defer stdout.Close()
	if err := child.Start(); err != nil {
		t.Fatal("start isolated phone OTP consumer")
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
		t.Fatal("send private phone OTP fixture")
	}
	output := &io.LimitedReader{R: stdout, N: 32769}
	scanner := bufio.NewScanner(output)
	scanner.Buffer(make([]byte, 1024), 4096)
	const success = "identitytest phone OTP login verified"
	var captured, verified bool
	var assertionLine int
	for scanner.Scan() {
		line := scanner.Text()
		if command, ok := strings.CutPrefix(line, "IDENTITYTEST_PHONE_OTP_CAPTURE "); ok {
			if captured || verified {
				t.Fatal("unexpected repeated phone OTP capture request")
			}
			code := captureReferencePhoneOTPToolkitCode(t, call, f, workers, messages, command)
			if err := encoder.Encode(struct{ Code string }{Code: code}); err != nil || stdin.Close() != nil {
				t.Fatal("send only the original captured phone OTP to the isolated consumer")
			}
			captured = true
			continue
		}
		if location, ok := strings.CutPrefix(strings.TrimSpace(line), "reference_phone_otp_login_test.go:"); ok {
			digits, message, bounded := strings.Cut(location, ": ")
			if bounded && len(digits) <= 4 {
				assertionLine, _ = strconv.Atoi(digits)
				line = message
			}
		}
		if line == success {
			if !captured || verified {
				t.Fatal("unexpected phone OTP success marker")
			}
			verified = true
		}
	}
	if scanner.Err() != nil || output.N == 0 {
		t.Fatal("isolated phone OTP consumer exceeded output bounds")
	}
	err = child.Wait()
	waited = true
	if err != nil || !verified {
		t.Fatalf("isolated consumer did not verify native phone OTP login (child assertion line %d)", assertionLine)
	}
	t.Log("external verified HTTPS consumer passed:", success)
}

func captureReferencePhoneOTPToolkitCode(t *testing.T, ctx context.Context, f liveStores, workers reference.WorkerSet, messages <-chan string, command string) string {
	t.Helper()
	if _, err := identity.ParseCommandID(command); err != nil {
		t.Fatal("invalid original phone OTP send command")
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(command)
	if err != nil || len(key) != 16 {
		t.Fatal("invalid native OTP command custody")
	}
	var issued bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM otp_store.challenges
 WHERE tenant_id=$1 AND challenge_id=$2 AND issue_command_id=$3 AND purpose='signin' AND state='issued')`,
		otpTenant, command, key).Scan(&issued); err != nil || !issued {
		t.Fatal("original accepted send did not retain its native phone OTP challenge")
	}
	if result, err := workers.ProcessDeliveryOne(ctx, 1); err != nil || !result.Claimed {
		t.Fatal("native SMS delivery did not claim the original phone OTP")
	}
	select {
	case code, ok := <-messages:
		if !ok || len(code) != 6 || strings.Trim(code, "0123456789") != "" {
			t.Fatal("invalid private phone OTP capture")
		}
		return code
	case <-ctx.Done():
		t.Fatal("original private phone OTP was not delivered")
		return ""
	}
}
