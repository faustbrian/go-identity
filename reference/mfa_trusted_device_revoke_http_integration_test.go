//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferenceTrustedDeviceRevokeHTTPFromRealSessionAndFreshTOTP(t *testing.T) {
	fixture := &referenceTrustedDeviceRevokeFixture{http: true}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, activeStepUp: true,
		trustedDeviceRevokeStepUp: true, passwordMFA: true,
		passwordTOTPTrustedDevice: &referencePasswordTOTPTrustedDeviceFixture{trustRequested: true},
		trustedDeviceRevocation:   fixture,
	}, true)
	if !fixture.completed || !fixture.ready {
		t.Fatal("selected actual HTTPS revocation did not complete its native journey and server readiness")
	}
}

func (p *referenceTrustedDeviceRevokeFixture) configureHTTP(c *reference.StoreConfiguration) {
	origins := make([]identityhttp.Origin, len(c.MFAEnrollment.ActiveStepUp.AllowedOrigins))
	for i, origin := range c.MFAEnrollment.ActiveStepUp.AllowedOrigins {
		origins[i] = identityhttp.Origin(origin)
	}
	c.HTTPMFATrustedDeviceRevoke = &reference.HTTPMFATrustedDeviceRevokeConfiguration{TrustedOrigins: origins,
		RateNamespace: "reference-mfa-trusted-device-revoke-http", RateKey: [32]byte{0xe2}}
	c.HTTPMFAActiveStepUp = &reference.HTTPMFAActiveStepUpConfiguration{Purposes: []auth.Purpose{"identity.mfa.trusted-device-revoke"}, TrustedOrigins: origins,
		VerificationNamespace: "reference-mfa-trusted-device-step-up-http", VerificationKey: [32]byte{0xe3}}
}

func assertReferenceTrustedDeviceRevokeHTTPUnselected(t *testing.T, ctx context.Context, client *http.Client, base, origin, bearer, csrf string, configuration *reference.StoreConfiguration) {
	t.Helper()
	cookie, err := configuration.Session.Native.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	request := referenceTrustedDeviceRevokeHTTPRequest(t, ctx, base, origin, bearer, csrf, cookie.Name, []byte(`{}`))
	response, err := client.Do(request)
	if err != nil {
		t.Fatal("native-only revocation route absence check unavailable")
	}
	_, readErr := io.Copy(io.Discard, io.LimitReader(response.Body, 4097))
	closeErr := response.Body.Close()
	if response.StatusCode != http.StatusNotFound || readErr != nil || closeErr != nil || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("native Go revocation implicitly mounted a credential-bearing HTTP route", response.StatusCode)
	}
}

func invokeReferenceTrustedDeviceRevokeHTTP(t *testing.T, ctx context.Context, client *http.Client, base, origin, bearer, csrf, cookieName string, input mfa.TrustedDeviceRevokeRequest) (mfa.TrustedDeviceRevokeResult, error) {
	t.Helper()
	body := map[string]string{"commandID": string(input.CommandID), "proofID": string(input.FactorProof.ID)}
	if input.DeviceID != "" {
		body["deviceID"] = string(input.DeviceID)
	}
	wire, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	request := referenceTrustedDeviceRevokeHTTPRequest(t, ctx, base, origin, bearer, csrf, cookieName, wire)
	response, err := client.Do(request)
	if err != nil {
		return mfa.TrustedDeviceRevokeResult{}, err
	}
	data, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
	closeErr := response.Body.Close()
	if readErr != nil || closeErr != nil || len(data) > 4096 || response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("actual device-revocation HTTP response lost bounded no-store credential-free delivery")
	}
	var output struct {
		Revoked       bool
		CommitOutcome string
		CommandID     identity.CommandID
		Revocation    *struct {
			RevokedCount uint32
			Propagation  struct {
				Status           string
				AuthorityVersion uint64
			}
		}
		Error string
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&output); err != nil {
		t.Fatal("actual device-revocation HTTP response did not match its closed public JSON shape", err)
	}
	result := mfa.TrustedDeviceRevokeResult{CommandID: output.CommandID}
	switch output.CommitOutcome {
	case "committed":
		result.Outcome = identity.CommitOutcomeCommitted
	case "not_committed":
		result.Outcome = identity.CommitOutcomeNotCommitted
	case "unknown":
		result.Outcome = identity.CommitOutcomeUnknown
	case "conflict":
		result.Outcome = identity.CommitOutcomeConflict
	case "in_progress":
		result.Outcome = identity.CommitOutcomeInProgress
	case "none":
	default:
		t.Fatal("actual device-revocation HTTP response lost original outcome")
	}
	if response.StatusCode != http.StatusOK {
		if output.Revoked || output.Revocation != nil {
			t.Fatal("actual device-revocation denial disclosed count or propagation", response.StatusCode)
		}
		switch {
		case response.StatusCode == http.StatusForbidden && output.Error == "origin_or_csrf_denied" &&
			output.CommitOutcome == "none" && output.CommandID == "":
			return result, identity.ForbiddenError{}
		case response.StatusCode == http.StatusConflict && output.Error == "conflict" &&
			output.CommitOutcome == "none" && output.CommandID == "":
			return result, identity.ConflictError{}
		default:
			t.Fatal("unexpected device-revocation failure status or command outcome", response.StatusCode, output.CommitOutcome)
		}
	}
	if !output.Revoked || result.Outcome != identity.CommitOutcomeCommitted || output.CommandID != input.CommandID || output.Revocation == nil || output.Error != "" {
		t.Fatal("actual device-revocation HTTPS did not return exact known original commitment")
	}
	propagation := output.Revocation.Propagation
	if propagation.Status != "pending" {
		t.Fatal("actual native device revocation fabricated propagation completion")
	}
	observation, err := session.NewRevocationResult(session.RevocationResultSpec{CommandID: output.CommandID, Outcome: result.Outcome, Status: identity.RevocationPending, AuthorityVersion: propagation.AuthorityVersion})
	if err != nil {
		t.Fatal("actual device-revocation HTTP propagation was malformed", err)
	}
	result.Revocation = mfa.TrustedDeviceRevocationResult{Outcome: result.Outcome, RevokedCount: output.Revocation.RevokedCount, Propagation: observation}
	if err := result.Validate(); err != nil {
		t.Fatal("actual device-revocation HTTP result violated native typed contract", err)
	}
	return result, nil
}

func referenceTrustedDeviceRevokeHTTPRequest(t *testing.T, ctx context.Context, base, origin, bearer, csrf, cookieName string, body []byte) *http.Request {
	t.Helper()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/mfa/trusted-device-revoke", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", origin)
	if csrf != "" {
		request.Header.Set("X-CSRF-Token", csrf)
	}
	request.AddCookie(&http.Cookie{Name: cookieName, Value: bearer})
	return request
}
