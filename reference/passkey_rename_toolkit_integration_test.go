//go:build integration

package reference_test

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestReferencePostgresPasskeyRenameToolkit(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_PASSKEY_RENAME_BINARY") == "" {
		t.Skip("no isolated identitytest passkey rename binary supplied")
	}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, passkey: true, passkeyKeyed: true, passkeySessionHTTP: true, passkeyHTTP: true,
		passkeyRenameToolkit: true,
	}, true)
}

func TestReferencePostgresPasskeyRemovalToolkit(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_PASSKEY_DELETE_BINARY") == "" {
		t.Skip("no isolated identitytest passkey removal binary supplied")
	}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, passkey: true, passkeyKeyed: true, passkeySessionHTTP: true, passkeyHTTP: true,
		passkeyRemovalToolkit: true,
	}, true)
}

func runExternalPasskeyRename(t *testing.T, ctx context.Context, binary string, input referencePasskeyConsumerInput, sign func(string) []byte) {
	t.Helper()
	runExternalPasskeyMutation(t, ctx, binary, input, sign, "TestReferencePasskeyRenameLoopback",
		"IDENTITYTEST_REFERENCE_PASSKEY_RENAME_STDIN", "identitytest passkey rename verified", "reference_passkey_rename_test.go:")
}

func runExternalPasskeyMutation(t *testing.T, ctx context.Context, binary string, input referencePasskeyConsumerInput, sign func(string) []byte, selector, stdinEnv, marker, source string) {
	t.Helper()
	if !filepath.IsAbs(binary) || sign == nil {
		t.Fatal("external passkey mutation requires an absolute test binary and the original authenticator")
	}
	ctx, cancel := context.WithTimeout(ctx, 22*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "-test.run=^"+selector+"$", "-test.timeout=20s", "-test.v")
	cmd.Env = []string{stdinEnv + "=1"}
	cmd.Stderr = io.Discard
	cmd.WaitDelay = time.Second
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal("cannot open private passkey fixture input")
	}
	defer stdin.Close()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal("cannot open bounded passkey fixture output")
	}
	defer stdout.Close()
	if err := cmd.Start(); err != nil {
		t.Fatal("cannot start isolated passkey fixture")
	}
	var waited bool
	defer func() {
		if !waited {
			cancel()
			_ = cmd.Wait()
		}
	}()
	encoder := json.NewEncoder(stdin)
	if err := encoder.Encode(input); err != nil {
		t.Fatal("original passkey fixture delivery failed")
	}
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 1024), 4096)
	var challenged, verified bool
	var assertionLine int
	for scanner.Scan() {
		line := scanner.Text()
		if challenge, ok := strings.CutPrefix(line, "identitytest-passkey-assertion "); ok {
			binaryChallenge, err := base64.RawURLEncoding.Strict().DecodeString(challenge)
			canonical := err == nil && len(binaryChallenge) > 0 && len(challenge) <= 1024 && base64.RawURLEncoding.EncodeToString(binaryChallenge) == challenge
			clear(binaryChallenge)
			if challenged || !canonical {
				t.Fatal("invalid passkey fixture challenge control line")
			}
			challenged = true
			assertion := sign(challenge)
			err = encoder.Encode(struct{ Assertion json.RawMessage }{assertion})
			clear(assertion)
			if err != nil || stdin.Close() != nil {
				t.Fatal("fresh passkey assertion delivery failed")
			}
		} else if line == marker {
			if !challenged || verified {
				t.Fatal("unexpected passkey fixture success marker")
			}
			verified = true
		} else if location, ok := strings.CutPrefix(strings.TrimSpace(line), source); ok {
			if digits, _, ok := strings.Cut(location, ":"); ok && len(digits) <= 4 {
				assertionLine, _ = strconv.Atoi(digits)
			}
		}
	}
	if scanner.Err() != nil {
		t.Fatal("invalid bounded passkey fixture output")
	}
	err = cmd.Wait()
	waited = true
	if err != nil || !verified {
		t.Fatalf("external passkey mutation did not verify native completion (child assertion line %d)", assertionLine)
	}
	t.Log("external verified HTTPS consumer passed:", marker)
}
