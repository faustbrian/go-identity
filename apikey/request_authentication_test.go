package apikey_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
)

type requestAuthenticationClock struct{ now time.Time }

func (c *requestAuthenticationClock) Now() time.Time { return c.now }

type requestAuthenticationVerifier struct {
	result                    apikey.AtomicVerificationResult
	err                       error
	calls, reconciles, debits int
	request                   apikey.AtomicVerificationRequest
	beforeReturn              func()
}

func (v *requestAuthenticationVerifier) VerifyAndConsume(_ context.Context, r apikey.AtomicVerificationRequest) (apikey.AtomicVerificationResult, error) {
	v.calls++
	v.request = r
	if v.result.State == apikey.VerificationAttemptDebited {
		v.debits++
	}
	if v.beforeReturn != nil {
		v.beforeReturn()
	}
	return v.result, v.err
}
func (v *requestAuthenticationVerifier) ReconcileVerifyAndConsume(context.Context, apikey.VerificationReconcileQuery) (apikey.AtomicVerificationResult, error) {
	v.reconciles++
	return v.result, v.err
}

func requestAuthenticationFixture(t *testing.T, quota bool) (apikey.AuthenticatorConfig, apikey.RequestAuthenticationRequest, *requestAuthenticationVerifier, *requestAuthenticationClock) {
	t.Helper()
	c := configuration(t)
	if quota {
		spec := c.Spec()
		spec.Quota = apikey.QuotaTokenBucket
		spec.TokenBucket = apikey.TokenBucketPolicy{Capacity: 10, RefillAmount: 1, RefillInterval: time.Minute}
		var err error
		c, err = apikey.NewConfiguration(spec)
		if err != nil {
			t.Fatal(err)
		}
	}
	start := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	clock := &requestAuthenticationClock{now: start.Add(2 * time.Second)}
	owner, err := apikey.NewOwner(apikey.OwnerSpec{TenantID: "tenant-a", Kind: apikey.OwnerUser, UserID: "user-a", Version: 3})
	if err != nil {
		t.Fatal(err)
	}
	issuedOwner, _ := apikey.NewOwner(apikey.OwnerSpec{TenantID: "tenant-a", Kind: apikey.OwnerUser, UserID: "user-a", Version: 1})
	id, _ := apikey.ParseVerificationAttemptID("AQEBAQEBAQEBAQEBAQEBAQ")
	record := apikey.Record{ID: "key-a", Owner: issuedOwner, Version: 7, AuthorityVersion: 5, RootID: "key-a", RootVersion: 5,
		ConfigurationID: c.Spec().ID, ConfigurationRevision: c.Spec().Revision, Status: apikey.KeyActive,
		Grant: []string{"invoice.read", "invoice.write"}, CreatedAt: start.Add(-time.Hour), ExpiresAt: start.Add(time.Hour),
		Issuer: c.Spec().Issuer, Environment: c.Spec().Environment, Audience: c.Spec().Audience}
	result := apikey.AtomicVerificationResult{AttemptID: id, Fingerprint: [32]byte{1}, State: apikey.VerificationAttemptNotApplicable, Outcome: identity.CommitOutcomeCommitted,
		Original: identity.RecoveryQuery{CommandID: identity.CommandID(id), TenantID: "tenant-a", UserID: "user-a", ActorKind: authorization.SubjectAPIKey, ActorID: "key-a", OperationID: "identity.apikey.verify"},
		Result: &apikey.VerificationResult{Record: record, Owner: owner, Grant: []string{"invoice.read"}, PolicyVersion: 4,
			ConfigurationAuthority: apikey.ConfigurationAuthorityBinding{TenantID: "tenant-a", ConfigurationID: c.Spec().ID, Version: 8},
			ReadStartedAt:          start, VerifiedAt: start.Add(time.Second), ValidUntil: start.Add(20 * time.Second)}}
	debit := uint64(0)
	if quota {
		debit = 1
		result.State = apikey.VerificationAttemptDebited
		result.Quota = &apikey.QuotaMetadata{TokenBucketPolicy: c.Spec().TokenBucket, Remaining: 9, ObservedAt: start.Add(time.Second)}
	}
	verifier := &requestAuthenticationVerifier{result: result}
	secret, err := apikey.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := secret.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	config := apikey.AuthenticatorConfig{Enabled: true, Header: "x-api-key", Configuration: c, Verifier: verifier, Clock: clock, DebitAmount: debit, CompetingHeaders: []string{"x-other-key"}}
	req := apikey.RequestAuthenticationRequest{AttemptID: id, TenantID: "tenant-a", Candidate: "key-a", Headers: []apikey.RequestHeader{{Name: "X-Api-Key", Value: wire}}, RequiredPermissions: []string{"invoice.read"}}
	return config, req, verifier, clock
}

func requestAuthenticationContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestRequestAuthenticationOneOriginalVerificationAndNoDownstreamDebit(t *testing.T) {
	for _, quota := range []bool{false, true} {
		t.Run(fmt.Sprintf("quota-%v", quota), func(t *testing.T) {
			config, req, verifier, clock := requestAuthenticationFixture(t, quota)
			adapter, err := apikey.NewAuthenticatorAdapter(config)
			if err != nil {
				t.Fatal(err)
			}
			out, err := adapter.Authenticate(requestAuthenticationContext(t), req)
			if err != nil || !out.Selected {
				t.Fatalf("admit known user: %v", err)
			}
			if verifier.calls != 1 || verifier.reconciles != 0 || verifier.request.AttemptID != req.AttemptID || verifier.request.DebitAmount != config.DebitAmount || verifier.request.ConfigurationID != config.Configuration.Spec().ID {
				t.Fatal("original request was not used exactly once")
			}
			for range 3 {
				subject, err := out.Principal.Authorize("tenant-a", []string{"invoice.read"}, clock.now)
				if err != nil || subject.Kind != authorization.SubjectUser || subject.ID != "user-a" {
					t.Fatalf("scoped USER authorization: %v", err)
				}
			}
			if verifier.calls != 1 || verifier.reconciles != 0 || verifier.debits != int(config.DebitAmount) {
				t.Fatal("downstream reuse invoked verification/debit")
			}
			if _, err := out.Principal.Authorize("tenant-b", nil, clock.now); !errors.Is(err, apikey.ErrDenied) {
				t.Fatal("foreign tenant allowed")
			}
			if _, err := out.Principal.Authorize("tenant-a", []string{"invoice.write"}, clock.now); !errors.Is(err, apikey.ErrDenied) {
				t.Fatal("immutable grant used instead of current narrowed grant")
			}
			original := out.Principal.Verification()
			if original.Result.Owner.Version() != 3 || original.Result.Record.Owner.Version() != 1 || original.Result.Record.AuthorityVersion != 5 || original.Result.Record.Version != 7 || original.Result.ConfigurationAuthority.Version != 8 {
				t.Fatal("original authority provenance lost")
			}
			original.Result.Grant[0] = "invoice.write"
			out.Verification.Result.Grant[0] = "invoice.write"
			verifier.result.Result.Grant[0] = "invoice.write"
			if _, err := out.Principal.Authorize("tenant-a", []string{"invoice.write"}, clock.now); err == nil {
				t.Fatal("caller/source mutation expanded private principal")
			}
		})
	}
}

func TestRequestAuthenticationHeaderAdmissionBeforeLookup(t *testing.T) {
	for _, name := range []string{"duplicate", "case-duplicate", "authorization", "cookie", "other-header", "empty", "comma-joined", "malformed", "missing", "many", "foreign-tenant", "zero-attempt", "unbounded-context", "canceled", "non-ascii-name", "invalid-permissions"} {
		t.Run(name, func(t *testing.T) {
			config, req, verifier, _ := requestAuthenticationFixture(t, false)
			ctx := requestAuthenticationContext(t)
			switch name {
			case "duplicate":
				req.Headers = append(req.Headers, req.Headers[0])
			case "case-duplicate":
				req.Headers = append(req.Headers, apikey.RequestHeader{Name: "x-api-key", Value: req.Headers[0].Value})
			case "authorization":
				req.Headers = append(req.Headers, apikey.RequestHeader{Name: "Authorization", Value: "Bearer ignored"})
			case "cookie":
				req.Headers = append(req.Headers, apikey.RequestHeader{Name: "Cookie", Value: "ignored=ignored"})
			case "other-header":
				req.Headers = append(req.Headers, apikey.RequestHeader{Name: "X-Other-Key", Value: "ignored"})
			case "empty":
				req.Headers[0].Value = ""
			case "comma-joined":
				req.Headers[0].Value += "," + req.Headers[0].Value
			case "malformed":
				req.Headers[0].Value = "not-a-credential"
			case "missing":
				req.Headers = nil
			case "many":
				req.Headers = make([]apikey.RequestHeader, 129)
			case "foreign-tenant":
				req.TenantID = ""
			case "zero-attempt":
				req.AttemptID = ""
			case "unbounded-context":
				ctx = context.Background()
			case "canceled":
				canceled, cancel := context.WithCancel(ctx)
				cancel()
				ctx = canceled
			case "non-ascii-name":
				req.Headers[0].Name = "X-Api-\u212aey"
			case "invalid-permissions":
				req.RequiredPermissions = make([]string, 65)
			}
			adapter, err := apikey.NewAuthenticatorAdapter(config)
			if err != nil {
				t.Fatal(err)
			}
			out, err := adapter.Authenticate(ctx, req)
			if name == "missing" {
				if err != nil || out.Selected {
					t.Fatal("missing header acquired authentication meaning")
				}
			} else if err == nil {
				t.Fatal("invalid/ambiguous request admitted")
			}
			if verifier.calls != 0 {
				t.Fatal("rejected credential reached lookup/debit")
			}
			if _, err := out.Principal.Authorize("tenant-a", nil, config.Clock.Now()); err == nil {
				t.Fatal("rejected request carried principal")
			}
		})
	}
}

func TestRequestAuthenticationCancellationEndsPrincipalAuthority(t *testing.T) {
	config, req, _, clock := requestAuthenticationFixture(t, false)
	adapter, _ := apikey.NewAuthenticatorAdapter(config)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	out, err := adapter.Authenticate(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if _, err := out.Principal.Authorize("tenant-a", []string{"invoice.read"}, clock.now); err == nil {
		t.Fatal("ended request retained usable USER authority")
	}
}

func TestRequestAuthenticationDisabledHeaderHasNoMeaning(t *testing.T) {
	config, req, verifier, clock := requestAuthenticationFixture(t, false)
	config.Enabled = false
	req.Headers = append(req.Headers, req.Headers[0])
	adapter, err := apikey.NewAuthenticatorAdapter(config)
	if err != nil {
		t.Fatal(err)
	}
	out, err := adapter.Authenticate(nil, req)
	if err != nil || out.Selected || verifier.calls != 0 {
		t.Fatal("disabled profile interpreted a header")
	}
	if _, err := out.Principal.Authorize("tenant-a", nil, clock.now); err == nil {
		t.Fatal("disabled profile carried principal")
	}
}

func TestRequestAuthenticationDenialAndUnknownNeverGrantPrincipal(t *testing.T) {
	for _, name := range []string{"denied", "possible-debit", "possible-without-error", "source-error", "success-with-error", "historical", "organization", "foreign-tenant", "foreign-attempt", "foreign-profile", "foreign-candidate", "missing-required", "wrong-quota-state", "invalid-result", "expires-during-read"} {
		t.Run(name, func(t *testing.T) {
			config, req, verifier, clock := requestAuthenticationFixture(t, false)
			switch name {
			case "denied":
				verifier.result.State = apikey.VerificationAttemptNotDebited
				verifier.result.Result = nil
				verifier.err = apikey.ErrDenied
			case "possible-debit", "possible-without-error":
				verifier.result.State = apikey.VerificationAttemptPossibleDebit
				verifier.result.Outcome = identity.CommitOutcomeUnknown
				verifier.result.Result = nil
				if name == "possible-debit" {
					verifier.err = apikey.ErrDebitOutcomeUnknown{AttemptID: req.AttemptID}
				}
			case "source-error":
				verifier.result = apikey.AtomicVerificationResult{}
				verifier.err = context.DeadlineExceeded
			case "success-with-error":
				verifier.err = apikey.ErrDenied
			case "historical":
				verifier.result.Result = nil
			case "organization":
				owner, _ := apikey.NewOwner(apikey.OwnerSpec{TenantID: "tenant-a", Kind: apikey.OwnerOrganization, OrganizationID: "org-a", Version: 3})
				verifier.result.Result.Owner = owner
				verifier.result.Result.Record.Owner = owner
				verifier.result.Original.UserID = ""
				verifier.result.Original.AnonymousFlowID = string(req.AttemptID)
			case "foreign-tenant":
				req.TenantID = "tenant-b"
			case "foreign-attempt":
				req.AttemptID = "AgICAgICAgICAgICAgICAg"
			case "foreign-profile":
				spec := config.Configuration.Spec()
				spec.ID = "another-profile"
				config.Configuration, _ = apikey.NewConfiguration(spec)
			case "foreign-candidate":
				req.Candidate = "key-b"
			case "missing-required":
				req.RequiredPermissions = []string{"invoice.write"}
			case "wrong-quota-state":
				verifier.result.State = apikey.VerificationAttemptDebited
				verifier.result.Quota = &apikey.QuotaMetadata{TokenBucketPolicy: apikey.TokenBucketPolicy{Capacity: 10, RefillAmount: 1, RefillInterval: time.Minute}, Remaining: 9, ObservedAt: clock.now}
			case "invalid-result":
				verifier.result.Fingerprint = [32]byte{}
			case "expires-during-read":
				verifier.beforeReturn = func() { clock.now = verifier.result.Result.ValidUntil }
			}
			adapter, err := apikey.NewAuthenticatorAdapter(config)
			if err != nil {
				t.Fatal(err)
			}
			out, err := adapter.Authenticate(requestAuthenticationContext(t), req)
			if err == nil {
				t.Fatal("denied/uncertain result authenticated")
			}
			if _, err := out.Principal.Authorize(req.TenantID, nil, clock.now); err == nil {
				t.Fatal("denied/uncertain result carried principal")
			}
			if out.Verification.Result != nil {
				t.Fatal("denied/uncertain result exposed positive verification")
			}
			if verifier.calls != 1 || verifier.reconciles != 0 {
				t.Fatal("denial/unknown tried a second authority")
			}
			if strings.HasPrefix(name, "possible") {
				var unknown apikey.ErrDebitOutcomeUnknown
				if !errors.As(err, &unknown) || unknown.AttemptID != req.AttemptID || out.Verification.AttemptID != req.AttemptID || out.Verification.Fingerprint != verifier.result.Fingerprint {
					t.Fatal("original unknown-debit recovery binding lost")
				}
			}
		})
	}
}

func TestRequestAuthenticationPrincipalCannotRenewOriginalExpiry(t *testing.T) {
	for _, keyExpiresFirst := range []bool{false, true} {
		config, req, verifier, clock := requestAuthenticationFixture(t, false)
		limit := verifier.result.Result.ValidUntil
		if keyExpiresFirst {
			limit = clock.now.Add(time.Second)
			verifier.result.Result.Record.ExpiresAt = limit
		}
		adapter, err := apikey.NewAuthenticatorAdapter(config)
		if err != nil {
			t.Fatal(err)
		}
		out, err := adapter.Authenticate(requestAuthenticationContext(t), req)
		if err != nil {
			t.Fatal(err)
		}
		if !out.Principal.ValidUntil().Equal(limit) {
			t.Fatal("principal did not retain earliest expiry")
		}
		copy := out.Principal
		for _, p := range []apikey.RequestPrincipal{out.Principal, copy} {
			if _, err := p.Authorize("tenant-a", nil, limit.Add(-time.Nanosecond)); err != nil {
				t.Fatal("lost original still-valid window")
			}
			if _, err := p.Authorize("tenant-a", nil, limit); err == nil {
				t.Fatal("copied principal prolonged authority")
			}
			if _, err := p.Authorize("tenant-a", nil, verifier.result.Result.VerifiedAt.Add(-time.Nanosecond)); err == nil {
				t.Fatal("principal authenticated before original verification")
			}
		}
	}
}

func TestRequestAuthenticationConfigurationAndRedaction(t *testing.T) {
	for _, name := range []string{"zero", "no-clock", "typed-nil-verifier", "uppercase", "authorization", "cookie", "set-cookie", "forwarded", "x-forwarded-for", "x-real-ip", "credential-overlap", "duplicate-competing", "wrong-debit"} {
		t.Run(name, func(t *testing.T) {
			config, _, _, _ := requestAuthenticationFixture(t, false)
			switch name {
			case "zero":
				config = apikey.AuthenticatorConfig{}
			case "no-clock":
				config.Clock = nil
			case "typed-nil-verifier":
				config.Verifier = (*requestAuthenticationVerifier)(nil)
			case "uppercase":
				config.Header = "X-Api-Key"
			case "credential-overlap":
				config.CompetingHeaders = []string{config.Header}
			case "duplicate-competing":
				config.CompetingHeaders = []string{"x-other-key", "x-other-key"}
			case "wrong-debit":
				config.DebitAmount = 1
			default:
				config.Header = name
			}
			if _, err := apikey.NewAuthenticatorAdapter(config); !errors.Is(err, apikey.ErrInvalid) {
				t.Fatal("unsafe configuration accepted")
			}
		})
	}
	config, req, _, clock := requestAuthenticationFixture(t, false)
	adapter, _ := apikey.NewAuthenticatorAdapter(config)
	out, err := adapter.Authenticate(requestAuthenticationContext(t), req)
	if err != nil {
		t.Fatal(err)
	}
	subject, err := out.Principal.Authorize("tenant-a", []string{"invoice.read"}, clock.now)
	if err != nil || subject.Kind != authorization.SubjectUser || subject.ID != "user-a" {
		t.Fatal("bounded request principal did not retain true USER identity")
	}
	for _, value := range []any{req, req.Headers[0], out, out.Principal} {
		if strings.Contains(fmt.Sprintf("%v %+v %#v", value, value, value), req.Headers[0].Value) {
			t.Fatal("credential in diagnostics")
		}
		if _, err := json.Marshal(value); !errors.Is(err, apikey.ErrDisclosure) {
			t.Fatal("sensitive authentication value serialized")
		}
	}
}

func TestRequestAuthenticationExplicitCustomHeaderAndLegacyProfile(t *testing.T) {
	config, req, verifier, clock := requestAuthenticationFixture(t, false)
	config.Header = "x-selected-key"
	config.CompetingHeaders = []string{"x-api-key"}
	adapter, err := apikey.NewAuthenticatorAdapter(config)
	if err != nil {
		t.Fatal(err)
	}
	out, err := adapter.Authenticate(requestAuthenticationContext(t), req)
	if err != nil || out.Selected || verifier.calls != 0 {
		t.Fatal("a similarly named unselected header acquired authentication meaning")
	}
	req.Headers[0].Name = "X-Selected-Key"
	out, err = adapter.Authenticate(requestAuthenticationContext(t), req)
	if err != nil || !out.Selected || verifier.calls != 1 {
		t.Fatal("explicit custom header not admitted")
	}

	config.Configuration = legacyConfiguration(t)
	config.Header = "x-api-key"
	config.CompetingHeaders = nil
	verifier.calls = 0
	record := &verifier.result.Result.Record
	record.ConfigurationID = config.Configuration.Spec().ID
	record.ConfigurationRevision = config.Configuration.Spec().Revision
	verifier.result.Result.ConfigurationAuthority.ConfigurationID = record.ConfigurationID
	legacy, _ := apikey.GenerateSecret()
	modernWire, _ := legacy.Reveal()
	req.Headers[0] = apikey.RequestHeader{Name: "X-Api-Key", Value: strings.TrimPrefix(modernWire, "idk_")}
	adapter, err = apikey.NewAuthenticatorAdapter(config)
	if err != nil {
		t.Fatal(err)
	}
	out, err = adapter.Authenticate(requestAuthenticationContext(t), req)
	if err != nil || verifier.calls != 1 {
		t.Fatalf("explicit bare legacy profile: %v", err)
	}
	if _, err := out.Principal.Authorize("tenant-a", nil, clock.now); err != nil {
		t.Fatal(err)
	}
	if verifier.request.Validate(config.Configuration) != nil {
		t.Fatal("legacy profile lost exact verifier arm")
	}
	if _, err := verifier.request.Secret.Digest(apikey.Pepper{}, "tenant-a", configuration(t)); err == nil {
		t.Fatal("legacy credential populated modern arm")
	}

	for _, bad := range []string{req.Headers[0].Value + ",other", req.Headers[0].Value + "\x00", req.Headers[0].Value + "\x7f", strings.Repeat("a", 4097)} {
		req.Headers[0].Value = bad
		out, err = adapter.Authenticate(requestAuthenticationContext(t), req)
		if err == nil || verifier.calls != 1 {
			t.Fatal("ambiguous/oversized legacy credential reached source")
		}
	}
}

func TestRequestAuthenticationSourceErrorAndContextDeadlineArePreserved(t *testing.T) {
	config, req, verifier, clock := requestAuthenticationFixture(t, false)
	verifier.result = apikey.AtomicVerificationResult{}
	verifier.err = context.DeadlineExceeded
	adapter, _ := apikey.NewAuthenticatorAdapter(config)
	if _, err := adapter.Authenticate(requestAuthenticationContext(t), req); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("source failure collapsed into credential denial")
	}

	config, req, verifier, clock = requestAuthenticationFixture(t, false)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	verifier.beforeReturn = cancel
	adapter, _ = apikey.NewAuthenticatorAdapter(config)
	out, err := adapter.Authenticate(ctx, req)
	if !errors.Is(err, context.Canceled) {
		t.Fatal("canceled source call admitted principal")
	}
	if _, err := out.Principal.Authorize("tenant-a", nil, clock.now); err == nil {
		t.Fatal("canceled result retained authority")
	}
}

func TestRequestAuthenticationHeaderCredentialBound(t *testing.T) {
	config, req, verifier, clock := requestAuthenticationFixture(t, false)
	config.Configuration = legacyConfiguration(t)
	verifier.result.Result.Record.ConfigurationID = config.Configuration.Spec().ID
	verifier.result.Result.Record.ConfigurationRevision = config.Configuration.Spec().Revision
	verifier.result.Result.ConfigurationAuthority.ConfigurationID = config.Configuration.Spec().ID
	adapter, err := apikey.NewAuthenticatorAdapter(config)
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{1025, 4096} {
		req.Headers[0].Value = strings.Repeat("a", size)
		out, err := adapter.Authenticate(requestAuthenticationContext(t), req)
		if !errors.Is(err, apikey.ErrInvalid) || verifier.calls != 0 {
			t.Fatal("credential beyond the public 1024-byte header bound reached native lookup")
		}
		if _, err := out.Principal.Authorize("tenant-a", nil, clock.now); err == nil {
			t.Fatal("oversized credential acquired authority")
		}
	}
	req.Headers[0].Value = strings.Repeat("a", 1024)
	out, err := adapter.Authenticate(requestAuthenticationContext(t), req)
	if err != nil || verifier.calls != 1 {
		t.Fatal("exact 1024-byte legacy header boundary rejected", err)
	}
	if _, err := out.Principal.Authorize("tenant-a", nil, clock.now); err != nil {
		t.Fatal(err)
	}
}

func FuzzRequestAuthenticationHeaders(f *testing.F) {
	for _, seed := range []struct{ name, value string }{{"x-api-key", ""}, {"X-API-KEY", "bad"}, {"X-Api-\u212aey", "bad"}, {"Cookie", "ignored"}, {"x-api-key", "bad,other"}, {"x-api-key", "\x00"}} {
		f.Add(seed.name, seed.value)
	}
	f.Fuzz(func(t *testing.T, name, value string) {
		config, req, verifier, clock := requestAuthenticationFixture(t, false)
		req.Headers = []apikey.RequestHeader{{Name: name, Value: value}}
		adapter, err := apikey.NewAuthenticatorAdapter(config)
		if err != nil {
			t.Fatal(err)
		}
		out, err := adapter.Authenticate(requestAuthenticationContext(t), req)
		if err != nil || !out.Selected {
			if _, principalErr := out.Principal.Authorize("tenant-a", nil, clock.now); principalErr == nil {
				t.Fatal("non-admitted input produced authority")
			}
		} else {
			if verifier.calls != 1 {
				t.Fatal("admitted input did not invoke exactly one verifier")
			}
		}
		if verifier.calls > 1 || verifier.reconciles != 0 {
			t.Fatal("header parsing retried original authority")
		}
	})
}
