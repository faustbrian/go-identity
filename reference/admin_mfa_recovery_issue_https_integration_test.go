//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresAdminMFARecoveryIssueHTTPS(t *testing.T) {
	// The native flag selects the existing genuine reset/capture/setup journey;
	// the additional explicit selector replaces only issuance with browser HTTP.
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
		adminMFARecoveryIssueGo: true, adminMFARecoveryIssueHTTP: true,
	}, true)
}

func configureReferenceAdminMFARecoveryIssueHTTPS(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	if c.AdminMFARecoveryIssue == nil || c.Session == nil || c.HTTPRate == nil {
		t.Fatal("administrative recovery HTTP requires the selected native issuance, session and shared rate owners")
	}
	c.HTTPAdminMFARecoveryIssue = &reference.HTTPAdminMFARecoveryIssueConfiguration{
		TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(origin)},
		AdminNamespace: "reference-mfa-recovery-admin", AdminKey: [32]byte{233},
		Denied: func(ctx context.Context, event organizationhttp.AdminRateEvent) error {
			if event.Operation != "identity.admin.mfa-recovery-issue" || event.Reason != "limited" && event.Reason != "unavailable" {
				t.Error("administrative recovery quota lost its exact operation or redacted denial reason")
			}
			return ctx.Err()
		},
	}
}

// Every initial issuance and retry in this branch traverses actual HTTPS. The
// returned ID is safe correlation, not a fabricated native CommandResult.
func beginReferenceAdminMFARecoveryIssueHTTPS(t *testing.T, ctx context.Context, client *http.Client, base, origin string, cookies []*http.Cookie, csrf string, intent mfa.AdminMFARecoveryIssueIntent, approval mfa.AdminMFARecoveryIssueApprovalReference) (identity.CommandID, func(), func()) {
	t.Helper()
	if !strings.HasPrefix(base, "https://") || len(cookies) != 1 || cookies[0].Value == "" || csrf == "" {
		t.Fatal("browser issuance requires original genuine administrator HTTPS cookie and synchronizer")
	}
	clientCommand, err := identity.ParseCommandID("AAAAAAAAAAAAAAAAAAAADQ")
	if err != nil {
		t.Fatal("deterministic browser issuance correlation is invalid")
	}
	s := intent.Spec()
	body := map[string]any{
		"commandID":         clientCommand,
		"approvalReference": "mfa-recovery-issue-approval.v1." + string(approval.ID()),
		"targetSubjectID":   s.UserID, "approverID": s.ApproverID, "reason": s.Reason,
		"resetCommandID": s.ResetCommandID, "resetFactorAuthorityVersion": s.ResetFactorAuthorityVersion,
		"resetCascadeID": s.ResetCascadeID, "resetCascadeGeneration": s.ResetCascadeGeneration,
		"identifierKind": s.IdentifierKind, "identifierID": s.IdentifierID,
		"identifierVersion": s.IdentifierVersion, "verificationVersion": s.VerificationVersion,
	}
	invoke := func(body map[string]any) (int, map[string]json.RawMessage) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal("encode closed browser issuance request")
		}
		defer clear(wire)
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/admin/mfa-recovery-issue", bytes.NewReader(wire))
		if err != nil {
			t.Fatal("construct browser issuance request")
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", origin)
		request.Header.Set("X-CSRF-Token", csrf)
		request.AddCookie(cookies[0])
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("browser issuance HTTPS transport failed")
		}
		wireResponse, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
		closeErr := response.Body.Close()
		defer clear(wireResponse)
		if readErr != nil || closeErr != nil || len(wireResponse) > 4096 || response.Header.Get("Cache-Control") != "no-store" ||
			!strings.HasPrefix(response.Header.Get("Content-Type"), "application/json") || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("browser issuance did not preserve bounded no-store credential-free JSON")
		}
		var projection map[string]json.RawMessage
		if json.Unmarshal(wireResponse, &projection) != nil {
			t.Fatal("browser issuance returned invalid safe JSON projection")
		}
		return response.StatusCode, projection
	}
	stringField := func(projection map[string]json.RawMessage, field string) string {
		t.Helper()
		var value string
		if json.Unmarshal(projection[field], &value) != nil {
			t.Fatal("browser issuance lost required safe projection field", field)
		}
		return value
	}
	status, first := invoke(body)
	var queued bool
	if status != http.StatusOK || len(first) != 4 || json.Unmarshal(first["queued"], &queued) != nil || !queued ||
		stringField(first, "requestCommandID") != string(clientCommand) || stringField(first, "commitOutcome") != "committed" {
		t.Fatal("browser issuance did not return exactly queued/requestCommandID/commandID/committed metadata")
	}
	command, err := identity.ParseCommandID(stringField(first, "commandID"))
	if err != nil || command == clientCommand || command == s.ResetCommandID || command == approval.ID() {
		t.Fatal("browser issuance did not preserve distinct native issue correlation")
	}
	replay := func() {
		t.Helper()
		status, repeated := invoke(body)
		if status != http.StatusOK || !reflect.DeepEqual(repeated, first) {
			t.Fatal("same-command browser retry changed its original safe queued projection")
		}
	}
	conflict := func() {
		t.Helper()
		changed := make(map[string]any, len(body))
		for field, value := range body {
			changed[field] = value
		}
		changed["reason"] = s.Reason + " changed"
		status, denied := invoke(changed)
		// The native conflict names no command, so the answer carries only
		// the client correlation.
		if status != http.StatusConflict || len(denied) != 3 || denied["commandID"] != nil || stringField(denied, "requestCommandID") != string(clientCommand) ||
			stringField(denied, "commitOutcome") != "conflict" || stringField(denied, "error") != "conflict" {
			t.Fatal("changed-intent same-command browser retry did not return exact safe conflict metadata")
		}
	}
	return command, replay, conflict
}
