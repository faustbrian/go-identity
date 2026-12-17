package postgres

import (
	"bytes"
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
)

func signinCallbackInputFixture(t *testing.T) (*signinStartPhase, signinStartOutput, oauth.SigninCallbackRequest, time.Time) {
	t.Helper()
	p := signinOutputFixture(t)
	_, _, key, now := signinBrowserFixture(t)
	p.input.Binding.PolicyID = "login"
	s := p.service
	s.config.PolicyID, s.config.Origin = "login", "https://app.example"
	s.config.FlowKeys = []session.DigestKey{key}
	s.config.Coordinator.AdmissionPolicy = &kernel.CommandQueryPolicy{PolicyVersion: 1}
	profile := s.profiles[p.input.Provider]
	profile.AuthorizationEndpoint, profile.TokenEndpoint = "https://issuer.example/authorize", "https://issuer.example/token"
	profile.ClientAuthentication, profile.Scopes, profile.Algorithms = oauth.PublicClient, []string{"openid"}, []string{"ES256"}
	profile.Timeout, profile.ClockSkew, profile.MaxResponseBytes, profile.MaxTokenBytes, profile.MaxCodeBytes = time.Second, time.Minute, 65536, 16384, 4096
	s.profiles[p.input.Provider] = profile
	wire, err := p.generateOutput(context.Background(), 1, risk.AuthenticationAdmission{})
	if err != nil {
		t.Fatal(err)
	}
	out, _, _, err := p.restoreOutput(context.Background(), 1, wire)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := oauth.ParseQueryCallback(context.Background(), (url.Values{"code": {"original-provider-code"}, "state": {out.Binding.State}, "iss": {profile.Issuer}}).Encode(), profile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(parsed.Destroy)
	return p, out, oauth.SigninCallbackRequest{Callback: parsed, TenantID: p.request.TenantID, FlowCookie: p.request.FlowCookie, Origin: p.request.Origin, Network: p.request.Network, Device: p.request.Device}, now
}

func TestSigninCallbackAuthenticatesOriginalBrowserAndCanonicalState(t *testing.T) {
	p, out, r, now := signinCallbackInputFixture(t)
	stored, err := p.openTransaction(context.Background(), out.Binding, out.BindingCiphertext)
	if err != nil {
		t.Fatal(err)
	}
	flow, err := p.service.authenticateSigninCallback(context.Background(), r, stored, p.flow, out.StateProofCiphertext, now)
	if err != nil {
		t.Fatal("original anonymous browser/canonical state rejected", err)
	}
	defer flow.destroy()
	if flow.statePlan != kernel.CapabilityPlan(stored.State) || flow.binding.Input.Binding.UserID != "" || flow.stateGrant.EnvelopeDigest() != flow.statePlan.ProofFingerprint {
		t.Fatal("callback selected a user or substituted original grant")
	}
	for name, change := range map[string]func(*oauth.SigninCallbackRequest){
		"other browser": func(r *oauth.SigninCallbackRequest) {
			r.FlowCookie = auth.NewBearerCredential("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE")
		},
		"other tenant": func(r *oauth.SigninCallbackRequest) { r.TenantID = "another-tenant" },
		"other origin": func(r *oauth.SigninCallbackRequest) { r.Origin = "https://another.example" },
		"other device": func(r *oauth.SigninCallbackRequest) { r.Device = "another-device" },
	} {
		t.Run(name, func(t *testing.T) {
			other := r
			change(&other)
			got, err := p.service.authenticateSigninCallback(context.Background(), other, stored, p.flow, out.StateProofCiphertext, now)
			defer got.destroy()
			if err == nil {
				t.Fatal("changed original callback binding admitted")
			}
		})
	}
	corrupt := bytes.Clone(out.StateProofCiphertext)
	corrupt[len(corrupt)-1] ^= 1
	if got, err := p.service.authenticateSigninCallback(context.Background(), r, stored, p.flow, corrupt, now); err == nil {
		got.destroy()
		t.Fatal("corrupt canonical proof admitted")
	}
	if got, err := p.service.authenticateSigninCallback(context.Background(), r, stored, p.flow, out.StateProofCiphertext, out.Binding.ExpiresAt); err == nil {
		got.destroy()
		t.Fatal("expired state renewed at callback")
	}
}

// The callback admission check runs on the application clock, while the
// database stamped the read start and the transaction. The application clock
// may trail those stamps within identity.MaximumStampLead; the read window
// and transaction deadlines stay judged no earlier than the stamps.
func TestSigninCallbackApplicationCheckToleratesAClockTrailingTheDatabase(t *testing.T) {
	read := time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC)
	issued := read.Add(-time.Second)
	expires := issued.Add(10 * time.Minute)
	for _, tc := range []struct {
		name        string
		application time.Time
		admitted    bool
	}{
		{"application trails the database stamps", read.Add(-100 * time.Millisecond), true},
		{"application trails beyond the maximum lead", read.Add(-identity.MaximumStampLead - time.Nanosecond), false},
		{"application just before the read window closes", read.Add(20*time.Second - time.Nanosecond), true},
		{"application at the read window deadline", read.Add(20 * time.Second), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at, err := signinCallbackApplicationInstant(tc.application, read, issued)
			admitted := err == nil && signinCallbackWindowOpen(at, read, issued, expires)
			if admitted != tc.admitted {
				t.Fatalf("admitted=%v, want %v: %v", admitted, tc.admitted, err)
			}
			var forbidden identity.ForbiddenError
			if err != nil && !errors.As(err, &forbidden) {
				t.Fatalf("stamp lead denial changed its error: %v", err)
			}
		})
	}
}

// A retained risk admission was prepared on the risk evaluator's clock and is
// rechecked on database time, which may trail it within
// identity.MaximumStampLead. The instant is never earlier than database time.
func TestAdmissionInstantToleratesADatabaseClockTrailingThePreparedAdmission(t *testing.T) {
	prepared := time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name     string
		database time.Time
		want     time.Time
		admitted bool
	}{
		{"database trails the admission", prepared.Add(-100 * time.Millisecond), prepared, true},
		{"database trails beyond the maximum lead", prepared.Add(-identity.MaximumStampLead - time.Nanosecond), time.Time{}, false},
		{"database after the admission", prepared.Add(time.Second), prepared.Add(time.Second), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at, err := admissionInstant(tc.database, prepared)
			if admitted := err == nil && !at.Before(prepared); admitted != tc.admitted {
				t.Fatalf("admitted=%v, want %v: %v", admitted, tc.admitted, err)
			}
			if tc.admitted && (!at.Equal(tc.want) || at.Before(tc.database)) {
				t.Fatalf("instant=%v, want %v and never before database %v", at, tc.want, tc.database)
			}
			if !tc.admitted && !errors.Is(err, risk.ErrInvalidAuthenticationAdmission) {
				t.Fatalf("stamp lead denial changed its error: %v", err)
			}
		})
	}
}
