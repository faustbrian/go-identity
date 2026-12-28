package apikeyhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	identityhttp "github.com/faustbrian/go-identity/http"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
)

type verifyRateBackend struct {
	ratelimit.StrictBackend
	calls int
	err   error
}

func (*verifyRateBackend) Name() string { return "verification-wire" }
func (b *verifyRateBackend) AdmitStrict(_ context.Context, r ratelimit.Request) (ratelimit.Decision, error) {
	b.calls++
	if b.err != nil {
		return ratelimit.Decision{}, b.err
	}
	return ratelimit.Decision{Allowed: true, Remaining: r.Policy.Limit() - r.Cost, Limit: r.Policy.Limit(), Reset: r.Now.Add(r.Policy.Period()), Reason: ratelimit.ReasonAllowed}, nil
}

type verifyNative struct {
	calls         int
	request       apikey.AtomicVerificationRequest
	configuration apikey.Configuration
	now           time.Time
	err           error
	change        func(*apikey.AtomicVerificationResult)
	resultError   func(apikey.AtomicVerificationRequest) error
	organization  bool
}

func (n *verifyNative) VerifyAndConsume(ctx context.Context, r apikey.AtomicVerificationRequest) (apikey.AtomicVerificationResult, error) {
	n.calls++
	n.request = r
	if _, bounded := ctx.Deadline(); !bounded || r.Validate(n.configuration) != nil {
		return apikey.AtomicVerificationResult{}, apikey.ErrInvalid
	}
	if n.err != nil {
		return apikey.AtomicVerificationResult{}, n.err
	}
	ownerSpec := apikey.OwnerSpec{TenantID: r.TenantID, Kind: apikey.OwnerUser, UserID: "user-a", Version: 1}
	original := identity.RecoveryQuery{CommandID: identity.CommandID(r.AttemptID), TenantID: r.TenantID, UserID: "user-a", ActorID: "key-a", ActorKind: authorization.SubjectAPIKey, OperationID: "identity.apikey.verify"}
	if n.organization {
		ownerSpec.Kind, ownerSpec.UserID, ownerSpec.OrganizationID = apikey.OwnerOrganization, "", "org-a"
		original.UserID, original.AnonymousFlowID = "", string(r.AttemptID)
	}
	owner, _ := apikey.NewOwner(ownerSpec)
	c := n.configuration.Spec()
	result := apikey.AtomicVerificationResult{AttemptID: r.AttemptID, Fingerprint: [32]byte{1}, Original: original, State: apikey.VerificationAttemptNotApplicable, Outcome: identity.CommitOutcomeCommitted,
		Result: &apikey.VerificationResult{Record: apikey.Record{ID: "key-a", Owner: owner, Version: 1, AuthorityVersion: 1, ConfigurationID: c.ID, ConfigurationRevision: c.Revision, Status: apikey.KeyActive, Grant: []string{"read", "write"}, CreatedAt: n.now.Add(-time.Hour), ExpiresAt: n.now.Add(time.Hour), RootID: "key-a", RootVersion: 1, Issuer: c.Issuer, Environment: c.Environment, Audience: c.Audience}, Owner: owner, Grant: []string{"read", "write"}, PolicyVersion: 1, ConfigurationAuthority: apikey.ConfigurationAuthorityBinding{TenantID: r.TenantID, ConfigurationID: c.ID, Version: 1}, ReadStartedAt: n.now, VerifiedAt: n.now, ValidUntil: n.now.Add(10 * time.Second)}}
	if n.change != nil {
		n.change(&result)
	}
	if n.resultError != nil {
		return result, n.resultError(r)
	}
	return result, nil
}
func (*verifyNative) ReconcileVerifyAndConsume(context.Context, apikey.VerificationReconcileQuery) (apikey.AtomicVerificationResult, error) {
	panic("HTTP verification must not reconcile")
}

func verificationFixture(t *testing.T) (VerificationConfig, *verifyNative, *verifyRateBackend, func(string) *http.Request) {
	t.Helper()
	f := newFixture(t)
	configuration, err := apikey.NewConfiguration(apikey.ConfigurationSpec{ID: "automation", Revision: 1, State: apikey.ConfigurationActive, Issuer: "https://issuer.example", Environment: "test", Audience: "resource-api", PermissionReduction: apikey.PermissionReductionNarrow, MaximumLifetime: 24 * time.Hour, MaximumRead: time.Second, ClockUncertainty: time.Millisecond, DecisionRaceBudget: time.Millisecond, Quota: apikey.QuotaUnlimited, Cache: apikey.CacheDisabled})
	if err != nil {
		t.Fatal(err)
	}
	n := &verifyNative{configuration: configuration, now: f.clock.now}
	b := &verifyRateBackend{}
	rate, err := identityhttp.NewAuthRateLimiter(identityhttp.AuthRateConfig{Shared: b, Namespace: "verify-wire", IdentifierKey: [32]byte{1}, Now: f.clock.Now, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rate.Close() })
	secret, _ := apikey.GenerateSecret()
	wire, _ := secret.Reveal()
	request := func(body string) *http.Request {
		r := f.request("verify", body)
		r.Header.Del("Idempotency-Key")
		r.Header.Set("Authorization", "Bearer "+wire)
		return r
	}
	return VerificationConfig{Network: f.config.Network, Verifier: n, Configuration: configuration, Rate: rate, Now: f.clock.Now, MaximumDuration: time.Second}, n, b, request
}

func TestVerificationUsesTrustedTenantAndOneNativeUnlimitedAttempt(t *testing.T) {
	for _, organization := range []bool{false, true} {
		c, n, b, request := verificationFixture(t)
		n.organization = organization
		h, err := NewVerificationHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		c.Network.TenantHosts[0].TenantID = "changed-after-construction"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request(`{"requiredPermissions":["write","read","read"]}`))
		if w.Code != 200 || n.calls != 1 || b.calls != 1 {
			t.Fatalf("verification did not succeed once: status %d native %d rate %d", w.Code, n.calls, b.calls)
		}
		if n.request.TenantID != "tenant-a" || n.request.ConfigurationID != "automation" || n.request.ConfigurationRevision != 1 || n.request.Candidate != "" || n.request.DebitAmount != 0 || !slices.Equal(n.request.RequiredPermissions, []string{"read", "write"}) {
			t.Fatal("trusted original native request was changed")
		}
		var out VerificationResponse
		if json.Unmarshal(w.Body.Bytes(), &out) != nil || !out.Valid || out.Principal == nil || out.Principal.KeyID != "key-a" || !out.Principal.ValidUntil.Equal(n.now.Add(10*time.Second)) || out.Quota != nil {
			t.Fatal("safe current principal was not projected")
		}
		if organization && (out.Principal.Owner.Kind != "organization" || out.Principal.Owner.OrganizationID != "org-a" || out.Principal.Owner.UserID != "") {
			t.Fatal("organization key was projected as a human")
		}
		if w.Header().Get("Cache-Control") != "no-store" || len(w.Header().Values("Set-Cookie")) != 0 || strings.Contains(w.Body.String(), "idk_") {
			t.Fatal("verification disclosed or issued credentials")
		}
	}
}

func TestVerificationNativeInvalidIsUniformAndUnavailableIsNotAuthority(t *testing.T) {
	for _, err := range []error{apikey.ErrDenied, apikey.ErrInvalid, errors.New("private native failure")} {
		c, n, _, request := verificationFixture(t)
		n.err = err
		h, buildErr := NewVerificationHandler(c)
		if buildErr != nil {
			t.Fatal(buildErr)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request(`{"requiredPermissions":[]}`))
		want := 401
		if !errors.Is(err, apikey.ErrDenied) && !errors.Is(err, apikey.ErrInvalid) {
			want = 503
		}
		if w.Code != want || strings.Contains(w.Body.String(), "private") || strings.Contains(w.Body.String(), "principal") || n.calls != 1 {
			t.Fatal("native failure disclosed authority or diagnostics", w.Code)
		}
		if want == 401 && w.Body.String() != "{\"valid\":false,\"error\":\"invalid_key\"}\n" {
			t.Fatal("credential denial was distinguishable")
		}
	}
}

// The exact retry of a purged attempt is a final 410 that names no principal.
func TestVerificationRetryHorizonIsFinal(t *testing.T) {
	c, n, _, request := verificationFixture(t)
	n.err = apikey.ErrRetryHorizonExpired
	h, err := NewVerificationHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(`{"requiredPermissions":[]}`))
	if w.Code != http.StatusGone || !strings.Contains(w.Body.String(), "retry_horizon_expired") || strings.Contains(w.Body.String(), "principal") || n.calls != 1 {
		t.Fatal("a purged attempt's retry was not a final 410", w.Code, w.Body.String())
	}
}

func TestVerificationUnknownPreservesOnlyMatchingOriginalAttempt(t *testing.T) {
	for _, name := range []string{"matching", "matching possible debit", "wrong tenant", "wrong operation", "wrong attempt", "wrong error identity"} {
		t.Run(name, func(t *testing.T) {
			c, n, _, request := verificationFixture(t)
			n.change = func(out *apikey.AtomicVerificationResult) {
				out.Result, out.State, out.Outcome = nil, apikey.VerificationAttemptNotDebited, identity.CommitOutcomeUnknown
				switch name {
				case "matching possible debit":
					out.State = apikey.VerificationAttemptPossibleDebit
				case "wrong tenant":
					out.Original.TenantID = "other"
				case "wrong operation":
					out.Original.OperationID = "identity.apikey.create"
				case "wrong attempt":
					id, _ := identity.NewCommandID()
					out.AttemptID = apikey.VerificationAttemptID(id)
				}
			}
			n.resultError = func(in apikey.AtomicVerificationRequest) error {
				if name == "matching possible debit" {
					return apikey.ErrDebitOutcomeUnknown{AttemptID: in.AttemptID}
				}
				if name == "wrong error identity" {
					id, _ := identity.NewCommandID()
					return identity.UnknownCommitError{CommandID: id}
				}
				return identity.UnknownCommitError{CommandID: identity.CommandID(in.AttemptID)}
			}
			h, err := NewVerificationHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request(`{"requiredPermissions":[]}`))
			var out map[string]json.RawMessage
			if json.Unmarshal(w.Body.Bytes(), &out) != nil || w.Code != 503 || n.calls != 1 {
				t.Fatal("unknown verification was retried or authorized")
			}
			if !strings.HasPrefix(name, "matching") {
				if len(out) != 2 || string(out["error"]) != `"unavailable"` {
					t.Fatal("mismatched uncertainty disclosed original attempt")
				}
			} else if len(out) != 3 || string(out["error"]) != `"verification_outcome_unknown"` || string(out["attemptID"]) != `"`+string(n.request.AttemptID)+`"` {
				t.Fatal("original native uncertainty was lost or extra data was disclosed")
			}
		})
	}
}

func TestVerificationRequiresCurrentOriginalUnlimitedResult(t *testing.T) {
	changes := map[string]func(*apikey.AtomicVerificationResult){
		"historical":   func(v *apikey.AtomicVerificationResult) { v.Result = nil },
		"expired":      func(v *apikey.AtomicVerificationResult) { v.Result.ValidUntil = v.Result.VerifiedAt },
		"other tenant": func(v *apikey.AtomicVerificationResult) { v.Original.TenantID = "other" },
		"other attempt": func(v *apikey.AtomicVerificationResult) {
			id, _ := identity.NewCommandID()
			v.AttemptID = apikey.VerificationAttemptID(id)
		},
		"missing permission": func(v *apikey.AtomicVerificationResult) { v.Result.Grant = []string{} },
		"quota":              func(v *apikey.AtomicVerificationResult) { v.State = apikey.VerificationAttemptDebited },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			c, n, _, request := verificationFixture(t)
			n.change = change
			h, err := NewVerificationHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request(`{"requiredPermissions":["read"]}`))
			if w.Code == 200 || strings.Contains(w.Body.String(), "principal") || n.calls != 1 {
				t.Fatal("noncurrent or mismatched native result conferred authority", w.Code)
			}
		})
	}
}

func TestVerificationClosedInputAndRateFailurePrecedeNativeOwner(t *testing.T) {
	for _, body := range []string{`{}`, `{"requiredPermissions":null}`, `{"requiredPermissions":[],"tenantID":"claimed"}`, `{"requiredPermissions":[],"secret":"not-a-source"}`, `{"requiredPermissions":["not a permission"]}`} {
		c, n, b, request := verificationFixture(t)
		h, err := NewVerificationHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request(body))
		if w.Code != 400 || n.calls != 0 || b.calls != 0 {
			t.Fatal("invalid closed request reached rate or native work", w.Code)
		}
	}
	c, n, b, request := verificationFixture(t)
	b.err = ratelimit.ErrUnavailable
	h, err := NewVerificationHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(`{"requiredPermissions":[]}`))
	if w.Code != 503 || n.calls != 0 || b.calls != 1 {
		t.Fatal("rate outage admitted native verification", w.Code)
	}
}

func TestVerificationConstructionRestrictsSelectedNativeProfile(t *testing.T) {
	for _, change := range []func(*VerificationConfig){
		func(c *VerificationConfig) { c.Verifier = (*verifyNative)(nil) },
		func(c *VerificationConfig) { c.Rate = nil },
		func(c *VerificationConfig) { c.Now = nil },
		func(c *VerificationConfig) { c.MaximumDuration = 0 },
		func(c *VerificationConfig) {
			s := c.Configuration.Spec()
			s.Quota = apikey.QuotaTokenBucket
			s.TokenBucket = apikey.TokenBucketPolicy{Capacity: 10, RefillAmount: 1, RefillInterval: time.Second}
			c.Configuration, _ = apikey.NewConfiguration(s)
		},
		func(c *VerificationConfig) {
			s := c.Configuration.Spec()
			s.Algorithm = apikey.AlgorithmLegacySHA256V1
			s.State = apikey.ConfigurationVerifyOnly
			c.Configuration, _ = apikey.NewConfiguration(s)
		},
	} {
		c, _, _, _ := verificationFixture(t)
		change(&c)
		if h, err := NewVerificationHandler(c); err == nil || h != nil {
			t.Fatal("invalid or unselected profile constructed")
		}
	}
}

func TestVerificationExplicitFeatureDocumentsTheExecutedContract(t *testing.T) {
	c, _, _, _ := verificationFixture(t)
	if _, err := NewVerificationFeature(VerificationFeatureConfig{VerificationConfig: c}); err == nil {
		t.Fatal("false selector created a contribution")
	}
	feature, err := NewVerificationFeature(VerificationFeatureConfig{VerificationConfig: c, Verify: true})
	if err != nil {
		t.Fatal(err)
	}
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	_, document, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "API key verification", Version: "1"}}, ops, nil)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]map[string]struct {
			RequestBody struct {
				Content map[string]struct {
					Schema struct {
						Required   []string
						Properties map[string]json.RawMessage
					}
				}
			}
		}
	}
	if json.Unmarshal(document.JSON(), &doc) != nil {
		t.Fatal("document was not JSON")
	}
	operation, present := doc.Paths["/v1/apikey/verify"]["post"]
	if !present || !slices.Equal(operation.RequestBody.Content["application/json"].Schema.Required, []string{"requiredPermissions"}) || len(operation.RequestBody.Content["application/json"].Schema.Properties) != 1 {
		t.Fatal("wire did not retain closed required permissions and canonical path")
	}
}

func FuzzVerificationClosedPermissions(f *testing.F) {
	for _, seed := range [][]byte{
		[]byte(`{"requiredPermissions":[]}`),
		[]byte(`{"requiredPermissions":["write","read","read"]}`),
		[]byte(`{"requiredPermissions":[],"requiredPermissions":["read"]}`),
		[]byte(`{"requiredPermissions":[`),
		[]byte(`{"requiredPermissions":null}`),
		[]byte(`{"requiredPermissions":[],"tenantID":"claimed"}`),
		{0xff, 0x00},
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > 65536 {
			t.Skip("outside the selected 64KiB request envelope")
		}
		c, native, _, request := verificationFixture(t)
		h, err := NewVerificationHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request(string(body)))
		if native.calls > 1 || strings.Contains(w.Body.String(), "idk_") || len(w.Header().Values("Set-Cookie")) != 0 {
			t.Fatal("verification repeated native work or disclosed credentials")
		}
		required, valid := verificationFuzzPermissions(body)
		if !valid && native.calls != 0 {
			t.Fatal("malformed closed input reached the native owner")
		}
		if native.calls == 0 {
			if w.Code == http.StatusOK {
				t.Fatal("verification succeeded without native authority")
			}
			return
		}
		slices.Sort(required)
		required = slices.Compact(required)
		if native.request.Validate(c.Configuration) != nil || !slices.Equal(native.request.RequiredPermissions, required) {
			t.Fatal("native request lost bounded canonical permission intent")
		}
	})
}

// The standard-library token stream is an independent wire-shape oracle: it
// retains duplicate object members instead of hiding them in an unmarshaled map.
func verificationFuzzPermissions(body []byte) ([]string, bool) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') {
		return nil, false
	}
	var permissions []string
	fields := 0
	for decoder.More() {
		name, err := decoder.Token()
		fields++
		if err != nil || name != "requiredPermissions" || fields != 1 || decoder.Decode(&permissions) != nil {
			return nil, false
		}
	}
	last, err := decoder.Token()
	var trailing any
	if err != nil || last != json.Delim('}') || decoder.Decode(&trailing) != io.EOF || fields != 1 || permissions == nil || len(permissions) > 64 {
		return nil, false
	}
	for _, permission := range permissions {
		if len(permission) == 0 || len(permission) > 128 || !utf8.ValidString(permission) {
			return nil, false
		}
		for _, r := range permission {
			if r <= ' ' || r == 0x7f {
				return nil, false
			}
		}
	}
	return permissions, true
}
