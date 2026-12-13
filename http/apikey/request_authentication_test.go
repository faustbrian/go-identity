package apikeyhttp

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
)

type extractionClock struct{ now time.Time }

func (c extractionClock) Now() time.Time { return c.now }

// Storage is a separate integration boundary. This double observes the exact
// admitted attempt while the real native adapter validates request authority.
type extractionVerifier struct {
	calls, reconciles int
	request           apikey.AtomicVerificationRequest
	result            apikey.AtomicVerificationResult
	err               error
}

func (v *extractionVerifier) VerifyAndConsume(_ context.Context, r apikey.AtomicVerificationRequest) (apikey.AtomicVerificationResult, error) {
	v.calls++
	v.request = r
	return v.result, v.err
}

func (v *extractionVerifier) ReconcileVerifyAndConsume(context.Context, apikey.VerificationReconcileQuery) (apikey.AtomicVerificationResult, error) {
	v.reconciles++
	return v.result, v.err
}

func extractionFixture(t *testing.T) (RequestAuthenticatorConfig, RequestAuthenticationSelection, *extractionVerifier, *http.Request, time.Time) {
	t.Helper()
	profile, err := apikey.NewConfiguration(apikey.ConfigurationSpec{
		ID: "automation", Revision: 1, State: apikey.ConfigurationActive,
		Issuer: "https://issuer.example", Environment: "test", Audience: "resource-api",
		PermissionReduction: apikey.PermissionReductionNarrow,
		MaximumLifetime:     90 * 24 * time.Hour, MaximumRead: time.Second,
		ClockUncertainty: time.Second, DecisionRaceBudget: time.Second,
		Quota: apikey.QuotaTokenBucket, Cache: apikey.CacheDisabled,
		TokenBucket: apikey.TokenBucketPolicy{Capacity: 10, RefillAmount: 1, RefillInterval: time.Minute},
	})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().UTC().Truncate(time.Second).Add(-2 * time.Second)
	now := start.Add(2 * time.Second)
	owner, err := apikey.NewOwner(apikey.OwnerSpec{TenantID: "tenant-a", Kind: apikey.OwnerUser, UserID: "user-a", Version: 3})
	if err != nil {
		t.Fatal(err)
	}
	attempt, err := apikey.ParseVerificationAttemptID("AQEBAQEBAQEBAQEBAQEBAQ")
	if err != nil {
		t.Fatal(err)
	}
	record := apikey.Record{ID: "key-a", Owner: owner, Version: 7, AuthorityVersion: 5, RootID: "key-a", RootVersion: 5,
		ConfigurationID: profile.Spec().ID, ConfigurationRevision: profile.Spec().Revision, Status: apikey.KeyActive,
		Grant: []string{"invoice.read", "invoice.write"}, CreatedAt: start.Add(-time.Hour), ExpiresAt: start.Add(time.Hour),
		Issuer: profile.Spec().Issuer, Environment: profile.Spec().Environment, Audience: profile.Spec().Audience}
	verifier := &extractionVerifier{result: apikey.AtomicVerificationResult{
		AttemptID: attempt, Fingerprint: [32]byte{1}, State: apikey.VerificationAttemptDebited, Outcome: identity.CommitOutcomeCommitted,
		Original: identity.RecoveryQuery{CommandID: identity.CommandID(attempt), TenantID: "tenant-a", UserID: "user-a", ActorKind: authorization.SubjectAPIKey, ActorID: "key-a", OperationID: "identity.apikey.verify"},
		Quota:    &apikey.QuotaMetadata{TokenBucketPolicy: profile.Spec().TokenBucket, Remaining: 9, ObservedAt: start.Add(time.Second)},
		Result: &apikey.VerificationResult{Record: record, Owner: owner, Grant: []string{"invoice.read"}, PolicyVersion: 4,
			ConfigurationAuthority: apikey.ConfigurationAuthorityBinding{TenantID: "tenant-a", ConfigurationID: profile.Spec().ID, Version: 8},
			ReadStartedAt:          start, VerifiedAt: start.Add(time.Second), ValidUntil: start.Add(20 * time.Second)},
	}}
	secret, err := apikey.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := secret.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	t.Cleanup(cancel)
	r := httptest.NewRequest(http.MethodGet, "https://resource.example/invoices?limit=20", nil).WithContext(ctx)
	r.Header["X-API-Key"] = []string{wire}
	config := RequestAuthenticatorConfig{Authentication: apikey.AuthenticatorConfig{
		Enabled: true, Header: "x-api-key", CompetingHeaders: []string{"x-other-key"}, Configuration: profile,
		DebitAmount: 1, Verifier: verifier, Clock: extractionClock{now},
	}, CompetingQueryParameters: []string{"api_key", "access_token"}}
	selection := RequestAuthenticationSelection{Allowed: true, AttemptID: attempt, TenantID: "tenant-a", Candidate: "key-a", RequiredPermissions: []string{"invoice.read"}}
	return config, selection, verifier, r, now
}

func TestRequestExtractionPreservesOriginalAttemptAndOpaquePrincipal(t *testing.T) {
	c, selection, verifier, r, now := extractionFixture(t)
	a, err := NewRequestAuthenticator(c)
	if err != nil {
		t.Fatal(err)
	}
	out, err := a.Authenticate(r, selection)
	if err != nil || !out.Selected {
		t.Fatalf("original header denied: %v", err)
	}
	if verifier.calls != 1 || verifier.reconciles != 0 || verifier.request.AttemptID != selection.AttemptID || verifier.request.TenantID != selection.TenantID || verifier.request.Candidate != selection.Candidate || verifier.request.DebitAmount != 1 {
		t.Fatal("original trusted selection did not reach one native verification")
	}
	for range 3 {
		subject, err := out.Principal.Authorize("tenant-a", []string{"invoice.read"}, now)
		if err != nil || subject.Kind != authorization.SubjectUser || subject.ID != "user-a" {
			t.Fatalf("request authority denied: %v", err)
		}
	}
	if _, err := out.Principal.Authorize("tenant-b", nil, now); err == nil {
		t.Fatal("foreign tenant acquired request authority")
	}
	if _, err := out.Principal.Authorize("tenant-a", []string{"invoice.write"}, now); err == nil {
		t.Fatal("current narrowed grant expanded")
	}
	if verifier.calls != 1 || verifier.reconciles != 0 {
		t.Fatal("downstream authorization repeated verification")
	}
}

func TestRequestExtractionDeclinesDisabledOrAbsentHeader(t *testing.T) {
	for _, disabled := range []bool{false, true} {
		c, selection, verifier, r, now := extractionFixture(t)
		if disabled {
			c.Authentication.Enabled = false
			selection.Allowed = false
			r.Header["Authorization"] = []string{"Bearer not-an-apikey"}
		} else {
			delete(r.Header, "X-API-Key")
			r.Header["Cookie"] = []string{"session=not-an-apikey"}
		}
		a, err := NewRequestAuthenticator(c)
		if err != nil {
			t.Fatal(err)
		}
		out, err := a.Authenticate(r, selection)
		if err != nil || out.Selected || verifier.calls != 0 || verifier.reconciles != 0 {
			t.Fatal("inactive credential invoked authentication")
		}
		if _, err := out.Principal.Authorize("tenant-a", nil, now); err == nil {
			t.Fatal("decline manufactured request authority")
		}
	}
}

func TestRequestExtractionAbsentHeaderDoesNotImposeAuthenticationEnvelope(t *testing.T) {
	for _, selected := range []bool{false, true} {
		t.Run(strconv.FormatBool(selected), func(t *testing.T) {
			c, selection, verifier, r, _ := extractionFixture(t)
			if !selected {
				delete(r.Header, "X-API-Key")
			}
			for i := range 129 {
				r.Header["X-Unrelated-"+strconv.Itoa(i)] = []string{"ordinary target metadata"}
			}
			a, err := NewRequestAuthenticator(c)
			if err != nil {
				t.Fatal(err)
			}
			out, err := a.Authenticate(r, selection)
			if selected && (err == nil || !out.Selected) {
				t.Fatal("selected oversized request did not retain selection and deny")
			}
			if !selected && (err != nil || out.Selected) {
				t.Fatal("absent credential imposed an authentication envelope on unrelated traffic")
			}
			if verifier.calls != 0 || verifier.reconciles != 0 {
				t.Fatal("unselected or oversized request invoked native verification")
			}
		})
	}
}

func TestRequestExtractionRejectsAmbiguousTransportBeforeLookup(t *testing.T) {
	cases := []struct {
		name string
		edit func(*http.Request, *RequestAuthenticationSelection)
	}{
		{"duplicate-occurrences", func(r *http.Request, _ *RequestAuthenticationSelection) {
			r.Header["X-API-Key"] = append(r.Header["X-API-Key"], r.Header["X-API-Key"][0])
		}},
		{"case-alias", func(r *http.Request, _ *RequestAuthenticationSelection) {
			r.Header["x-api-key"] = []string{r.Header["X-API-Key"][0]}
		}},
		{"comma-collapsed", func(r *http.Request, _ *RequestAuthenticationSelection) { r.Header["X-API-Key"][0] += ",extra" }},
		{"empty-occurrence", func(r *http.Request, _ *RequestAuthenticationSelection) { r.Header["X-API-Key"] = []string{""} }},
		{"empty-field-slice", func(r *http.Request, _ *RequestAuthenticationSelection) { r.Header["X-API-Key"] = nil }},
		{"cookie", func(r *http.Request, _ *RequestAuthenticationSelection) { r.Header["Cookie"] = []string{""} }},
		{"authorization", func(r *http.Request, _ *RequestAuthenticationSelection) { r.Header["authorization"] = []string{""} }},
		{"proxy-authorization", func(r *http.Request, _ *RequestAuthenticationSelection) {
			r.Header["Proxy-Authorization"] = []string{"Bearer other"}
		}},
		{"other-header", func(r *http.Request, _ *RequestAuthenticationSelection) { r.Header["X-Other-Key"] = []string{"other"} }},
		{"selected-query", func(r *http.Request, _ *RequestAuthenticationSelection) { r.URL.RawQuery = "x-api-key=other" }},
		{"encoded-query", func(r *http.Request, _ *RequestAuthenticationSelection) { r.URL.RawQuery = "%58-API-KEY=" }},
		{"declared-query", func(r *http.Request, _ *RequestAuthenticationSelection) { r.URL.RawQuery = "api_key=other" }},
		{"other-header-query", func(r *http.Request, _ *RequestAuthenticationSelection) { r.URL.RawQuery = "x-other-key=" }},
		{"malformed-query", func(r *http.Request, _ *RequestAuthenticationSelection) { r.URL.RawQuery = "limit=%zz" }},
		{"oversized-query", func(r *http.Request, _ *RequestAuthenticationSelection) {
			r.URL.RawQuery = "a=" + strings.Repeat("a", 8192)
		}},
		{"many-query-fields", func(r *http.Request, _ *RequestAuthenticationSelection) { r.URL.RawQuery = strings.Repeat("a=1&", 64) }},
		{"trailer-credential", func(r *http.Request, _ *RequestAuthenticationSelection) { r.Trailer = http.Header{"X-API-Key": nil} }},
		{"declared-trailer", func(r *http.Request, _ *RequestAuthenticationSelection) {
			r.Header["Trailer"] = []string{"X-Other-Key"}
		}},
		{"disallowed-endpoint", func(_ *http.Request, s *RequestAuthenticationSelection) { s.Allowed = false }},
		{"zero-attempt", func(_ *http.Request, s *RequestAuthenticationSelection) { s.AttemptID = "" }},
		{"spoofed-selection-headers", func(r *http.Request, s *RequestAuthenticationSelection) {
			s.TenantID = ""
			r.Header["X-Tenant-ID"] = []string{"tenant-a"}
		}},
		{"too-many-occurrences", func(r *http.Request, _ *RequestAuthenticationSelection) { r.Header["Accept"] = make([]string, 128) }},
		{"too-many-field-bytes", func(r *http.Request, _ *RequestAuthenticationSelection) {
			r.Header["Accept"] = []string{strings.Repeat("a", 64*1024)}
		}},
		{"malformed-unrelated-field", func(r *http.Request, _ *RequestAuthenticationSelection) {
			r.Header["Bad Header"] = []string{"ordinary target metadata"}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, selection, verifier, r, now := extractionFixture(t)
			tc.edit(r, &selection)
			a, err := NewRequestAuthenticator(c)
			if err != nil {
				t.Fatal(err)
			}
			out, err := a.Authenticate(r, selection)
			if err == nil || verifier.calls != 0 || verifier.reconciles != 0 {
				t.Fatal("ambiguous/unauthorized input reached verification")
			}
			if !out.Selected {
				t.Fatal("selected rejection was misreported as an absent credential")
			}
			if _, err := out.Principal.Authorize("tenant-a", nil, now); err == nil {
				t.Fatal("transport rejection retained authority")
			}
		})
	}
}

type unreadBody struct{ reads int }

func (b *unreadBody) Read([]byte) (int, error) { b.reads++; return 0, io.EOF }
func (*unreadBody) Close() error               { return nil }

func TestRequestExtractionMiddlewareKeepsBodyAndRequestLifetime(t *testing.T) {
	c, selection, verifier, r, now := extractionFixture(t)
	a, err := NewRequestAuthenticator(c)
	if err != nil {
		t.Fatal(err)
	}
	body := &unreadBody{}
	r.Body = body
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	r = r.WithContext(ctx)
	var principal apikey.RequestPrincipal
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out, err := a.Authenticate(r, selection)
		if err != nil {
			t.Errorf("middleware admission: %v", err)
			return
		}
		principal = out.Principal
		for range 2 {
			if _, err := principal.Authorize(selection.TenantID, selection.RequiredPermissions, now); err != nil {
				t.Error(err)
			}
		}
		w.WriteHeader(http.StatusNoContent)
	})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	cancel()
	if w.Code != http.StatusNoContent || body.reads != 0 || verifier.calls != 1 || verifier.reconciles != 0 || w.Header().Get("Set-Cookie") != "" {
		t.Fatal("middleware consumed body, repeated verification, or minted a cookie")
	}
	if _, err := principal.Authorize(selection.TenantID, nil, now); err == nil {
		t.Fatal("principal escaped request lifetime")
	}
}

func TestRequestExtractionUnknownDebitAndSourceFailureNeverFallback(t *testing.T) {
	for _, unknown := range []bool{false, true} {
		c, selection, verifier, r, now := extractionFixture(t)
		if unknown {
			verifier.result.State = apikey.VerificationAttemptPossibleDebit
			verifier.result.Result = nil
			verifier.result.Quota = nil
		} else {
			verifier.err = errors.New("test source unavailable")
		}
		a, err := NewRequestAuthenticator(c)
		if err != nil {
			t.Fatal(err)
		}
		out, err := a.Authenticate(r, selection)
		if err == nil || !out.Selected || verifier.calls != 1 || verifier.reconciles != 0 {
			t.Fatal("source failure retried or declined authentication")
		}
		if unknown {
			failure, ok := errors.AsType[apikey.ErrDebitOutcomeUnknown](err)
			if !ok || failure.AttemptID != selection.AttemptID || out.Verification.AttemptID != selection.AttemptID {
				t.Fatal("unknown debit lost original attempt")
			}
		}
		if _, err := out.Principal.Authorize(selection.TenantID, nil, now); err == nil {
			t.Fatal("source failure retained authority")
		}
	}
}
