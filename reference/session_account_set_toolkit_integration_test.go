//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

const referenceAccountSetToolkitBinary = "IDENTITYTEST_REFERENCE_ACCOUNT_SET_SELECT_BINARY"

func TestReferencePostgresNativeAccountSetToolkitHTTPS(t *testing.T) {
	binary := os.Getenv(referenceAccountSetToolkitBinary)
	if binary == "" {
		t.Skip("no isolated identitytest account-set consumer supplied")
	}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, sessionAccountSets: true, sessionAccountSetToolkitBinary: binary,
	})
}

type referenceAccountSetToolkitInput struct {
	Origin, TrustPEM             string
	Container                    http.Cookie
	Slots                        []http.Cookie
	CallerSlot, TargetSlot       uint8
	CurrentCSRF, TargetCSRF      string
	ContainerID, TargetSessionID string
	ExpectedSetVersion           uint64
	RequestKey                   string
}

func proveReferenceAccountSetToolkit(t *testing.T, ctx context.Context, client *http.Client, binary, base, origin, containerID string,
	container, firstSlot, secondSlot *http.Cookie, first, second organizationTestHuman) {
	t.Helper()
	if !filepath.IsAbs(binary) || base != origin || !referenceAdminInventoryLoopbackOrigin(origin) ||
		container == nil || firstSlot == nil || secondSlot == nil {
		t.Fatal("account-set toolkit requires the original loopback browser fixture")
	}
	bounded, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	trust := referenceAccountSetToolkitTrust(t, bounded, client, origin)
	fixture, err := json.Marshal(referenceAccountSetToolkitInput{
		Origin: origin, TrustPEM: trust, Container: *container, Slots: []http.Cookie{*firstSlot, *secondSlot},
		CallerSlot: 2, TargetSlot: 1, ContainerID: containerID, TargetSessionID: first.sessionID,
		CurrentCSRF: second.csrf, TargetCSRF: first.csrf, ExpectedSetVersion: 3, RequestKey: "external-account-set-select-first",
	})
	defer clear(fixture)
	if err != nil || len(fixture) > 16384 {
		t.Fatal("account-set fixture exceeds the private transfer bound")
	}
	command := exec.CommandContext(bounded, binary, "-test.run=^TestSessionAccountSetSelectExternalBridge$", "-test.count=1", "-test.timeout=12s")
	command.Env = []string{"IDENTITYTEST_ACCOUNT_SET_SELECT_BRIDGE=1", "GOMAXPROCS=2"}
	command.Stdin = bytes.NewReader(fixture)
	command.Stdout, command.Stderr = io.Discard, io.Discard
	command.WaitDelay = time.Second
	if err := command.Run(); err != nil {
		t.Fatal("external account-set selection or original receipt recovery failed")
	}
}

func referenceAccountSetToolkitTrust(t *testing.T, ctx context.Context, client *http.Client, origin string) string {
	t.Helper()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/v1/session/get", nil)
	if err != nil {
		t.Fatal("cannot construct account-set listener observation")
	}
	response, err := client.Do(request)
	if err != nil || response == nil || response.Body == nil {
		t.Fatal("cannot observe the genuine account-set listener")
	}
	n, readErr := io.Copy(io.Discard, io.LimitReader(response.Body, 4097))
	closeErr := response.Body.Close()
	if readErr != nil || closeErr != nil || n > 4096 || response.StatusCode != http.StatusOK || response.TLS == nil ||
		len(response.TLS.VerifiedChains) == 0 || len(response.TLS.PeerCertificates) == 0 {
		t.Fatal("account-set listener did not provide a verified loopback certificate")
	}
	certificate := response.TLS.PeerCertificates[0]
	if certificate == nil || certificate.VerifyHostname("127.0.0.1") != nil {
		t.Fatal("account-set listener certificate does not authenticate loopback")
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw}))
}
