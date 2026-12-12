package mfahttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
	rate "github.com/faustbrian/go-rate-limit/v2"
)

// This adapter is the established native-service transport boundary. Native
// signatures, proof consumption and atomic device effects are not simulated.
type trustedDeviceRevokeOwner struct {
	enableOwner
	last       mfa.TrustedDeviceRevokeRequest
	result     mfa.TrustedDeviceRevokeResult
	calls      int
	afterApply func()
}

func (o *trustedDeviceRevokeOwner) TrustedDeviceRevoke(ctx context.Context, r mfa.TrustedDeviceRevokeRequest) (mfa.TrustedDeviceRevokeResult, error) {
	if _, ok := ctx.Deadline(); !ok || r.Validate() != nil {
		panic("unbounded or invalid trusted-device revocation custody")
	}
	o.calls++
	o.last = r
	if o.afterApply != nil {
		o.afterApply()
	}
	return o.result, o.err
}

func (*trustedDeviceRevokeOwner) RecoverTrustedDeviceRevoke(context.Context, identity.RecoveryQuery, authorization.DecisionContext) (mfa.TrustedDeviceRevokeResult, error) {
	return mfa.TrustedDeviceRevokeResult{}, identity.UnavailableError{}
}

func trustedDeviceRevokeFixture(t *testing.T) (TrustedDeviceRevokeConfig, *trustedDeviceRevokeOwner, *enableReader, *enableClock, *http.Request) {
	t.Helper()
	c, _, reader, clock, r := uriFixture(t)
	command, _ := identity.NewCommandID()
	proofID, _ := identity.NewCommandID()
	b, _ := reader.observation.Session.Bindings()
	p := auth.ReauthenticationProof{Proof: auth.Proof{ID: auth.ProofID(proofID), Tenant: string(b.TenantID), Subject: string(b.UserID), Method: "totp", Assurance: auth.AssuranceMultiFactor, Purpose: "identity.mfa.trusted-device-revoke", Audience: "trusted-device-revoke", IssuedAt: clock.now, ExpiresAt: clock.now.Add(time.Minute)}, SessionID: b.SessionID, SessionVersion: b.Version, Action: "identity.mfa.trusted-device-revoke"}
	o := &trustedDeviceRevokeOwner{enableOwner: enableOwner{proof: p}}
	o.result = trustedDeviceRevokeResult(t, command, identity.CommitOutcomeCommitted, identity.RevocationCompleted)
	r.URL.Path = "/v1/mfa/trusted-device-revoke"
	r.RequestURI = r.URL.RequestURI()
	body := `{"commandID":"` + string(command) + `","proofID":"` + string(proofID) + `"}`
	r.Body, r.ContentLength = ioBody(body), int64(len(body))
	return TrustedDeviceRevokeConfig{Network: c.Network, Sessions: c.Sessions, Proofs: o, Service: o, Rate: c.Rate, Cookie: c.Cookie, TrustedOrigins: c.TrustedOrigins, PolicyRevision: c.PolicyRevision, Now: c.Now, MaximumDuration: c.MaximumDuration, MaximumAge: time.Minute}, o, reader, clock, r
}

func trustedDeviceRevokeResult(t *testing.T, command identity.CommandID, outcome identity.CommitOutcome, status identity.RevocationStatus) mfa.TrustedDeviceRevokeResult {
	t.Helper()
	spec := session.RevocationResultSpec{CommandID: command, Outcome: outcome, Status: status}
	var count uint32
	if outcome == identity.CommitOutcomeCommitted {
		spec.AuthorityVersion, count = 7, 1
	}
	p, err := session.NewRevocationResult(spec)
	if err != nil {
		t.Fatal(err)
	}
	return mfa.TrustedDeviceRevokeResult{CommandID: command, Outcome: outcome, Revocation: mfa.TrustedDeviceRevocationResult{Outcome: outcome, RevokedCount: count, Propagation: p}}
}

func TestTrustedDeviceRevokeHTTPRequiresExplicitNativeComposition(t *testing.T) {
	if h, err := NewTrustedDeviceRevokeHandler(TrustedDeviceRevokeConfig{}); err == nil || h != nil {
		t.Fatal("unconfigured revocation acquired authority")
	}
	for _, mutate := range []func(*TrustedDeviceRevokeConfig){
		func(c *TrustedDeviceRevokeConfig) { c.Proofs = (*trustedDeviceRevokeOwner)(nil) },
		func(c *TrustedDeviceRevokeConfig) { c.Service = (*trustedDeviceRevokeOwner)(nil) },
		func(c *TrustedDeviceRevokeConfig) { c.MaximumAge = 0 },
		func(c *TrustedDeviceRevokeConfig) { c.MaximumAge = 5*time.Minute + time.Nanosecond },
	} {
		c, _, _, _, _ := trustedDeviceRevokeFixture(t)
		mutate(&c)
		if h, err := NewTrustedDeviceRevokeHandler(c); err == nil || h != nil {
			t.Fatal("invalid startup policy acquired authority")
		}
	}
}

func TestTrustedDeviceRevokeHTTPPreservesOneAllAndOriginalRetry(t *testing.T) {
	for _, mode := range []string{"all", "one", "pending"} {
		t.Run(mode, func(t *testing.T) {
			c, o, _, _, r := trustedDeviceRevokeFixture(t)
			var device identity.CommandID
			if mode == "one" {
				device, _ = identity.NewCommandID()
				body := `{"commandID":"` + string(o.result.CommandID) + `","proofID":"` + string(o.proof.Proof.ID) + `","deviceID":"` + string(device) + `"}`
				r.Body, r.ContentLength = ioBody(body), int64(len(body))
			}
			status := "completed"
			if mode == "pending" {
				o.result = trustedDeviceRevokeResult(t, o.result.CommandID, identity.CommitOutcomeCommitted, identity.RevocationPending)
				status = "pending"
			}
			h, err := NewTrustedDeviceRevokeHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(r.Body)
			for range 2 {
				r.Body = ioBody(string(body))
				w := httptest.NewRecorder()
				w.Header().Set("Set-Cookie", "injected")
				w.Header().Set("Location", "injected")
				h.ServeHTTP(w, r)
				if w.Code != 200 || !strings.Contains(w.Body.String(), `"revoked":true`) || !strings.Contains(w.Body.String(), `"status":"`+status+`"`) || !strings.Contains(w.Body.String(), `"authorityVersion":7`) || !strings.Contains(w.Body.String(), `"revokedCount":1`) {
					t.Fatal("known original revocation did not preserve typed propagation", w.Code, w.Body.String())
				}
				if w.Header().Get("Set-Cookie") != "" || w.Header().Get("X-CSRF-Token") != "" || w.Header().Get("Location") != "" || w.Header().Get("Cache-Control") != "no-store" {
					t.Fatal("revocation issued session, redirect or cacheable response")
				}
				if o.last.CommandID != o.result.CommandID || o.last.FactorProof != o.proof.Proof || o.last.DeviceID != mfa.TrustedDeviceID(device) || o.last.Origin != "https://tenant.example" || o.last.Network != "198.51.100.7" || o.last.Caller.Request.Action != "identity.mfa.trusted-device-revoke" {
					t.Fatal("transport changed original identity, target or proof custody")
				}
			}
			if o.calls != 2 {
				t.Fatal("exact retry was blocked before native owner")
			}
		})
	}
}

func TestTrustedDeviceRevokeHTTPWithholdsCountsOutsideValidatedCommit(t *testing.T) {
	for _, mode := range []string{"noop", "unknown", "conflict", "in-progress", "typed-unknown", "typed-foreign", "error", "cancel", "expired", "foreign-command", "zero-count", "invalid-count", "invalid-propagation", "foreign-propagation", "mismatch-outcome", "invalid-outcome"} {
		t.Run(mode, func(t *testing.T) {
			c, o, _, clock, r := trustedDeviceRevokeFixture(t)
			wantStatus, wantOutcome := 503, "committed"
			switch mode {
			case "noop":
				o.result = trustedDeviceRevokeResult(t, o.result.CommandID, identity.CommitOutcomeNotCommitted, 0)
				wantStatus, wantOutcome = 200, "not_committed"
			case "unknown":
				o.result = trustedDeviceRevokeResult(t, o.result.CommandID, identity.CommitOutcomeUnknown, identity.RevocationUnknown)
				wantOutcome = "unknown"
			case "conflict":
				o.result = trustedDeviceRevokeResult(t, o.result.CommandID, identity.CommitOutcomeConflict, 0)
				wantStatus, wantOutcome = 409, "conflict"
			case "in-progress":
				o.result = trustedDeviceRevokeResult(t, o.result.CommandID, identity.CommitOutcomeInProgress, 0)
				wantStatus, wantOutcome = 409, "in_progress"
			case "typed-unknown":
				o.err = identity.UnknownCommitError{CommandID: o.result.CommandID}
				o.result = mfa.TrustedDeviceRevokeResult{}
				wantOutcome = "unknown"
			case "typed-foreign":
				other, _ := identity.NewCommandID()
				o.err = identity.UnknownCommitError{CommandID: other}
				o.result = mfa.TrustedDeviceRevokeResult{}
				wantOutcome = "none"
			case "error":
				o.err = identity.UnavailableError{}
			case "cancel":
				ctx, cancel := context.WithCancel(r.Context())
				defer cancel()
				r = r.WithContext(ctx)
				o.afterApply = cancel
			case "expired":
				o.afterApply = func() { clock.now = clock.now.Add(21 * time.Second) }
			case "foreign-command":
				o.result.CommandID, _ = identity.NewCommandID()
				wantOutcome = "none"
			case "invalid-count":
				o.result.Revocation.RevokedCount = 101
				wantOutcome = "none"
			case "zero-count":
				o.result.Revocation.RevokedCount = 0
				wantOutcome = "none"
			case "invalid-propagation":
				o.result.Revocation.Propagation = session.RevocationResult{}
				wantOutcome = "none"
			case "foreign-propagation":
				other, _ := identity.NewCommandID()
				foreign := trustedDeviceRevokeResult(t, other, identity.CommitOutcomeCommitted, identity.RevocationCompleted)
				o.result.Revocation.Propagation = foreign.Revocation.Propagation
				wantOutcome = "none"
			case "mismatch-outcome":
				o.result.Revocation.Outcome = identity.CommitOutcomeUnknown
				wantOutcome = "none"
			case "invalid-outcome":
				o.result.Outcome = identity.CommitOutcome(99)
				wantOutcome = "none"
			}
			h, err := NewTrustedDeviceRevokeHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != wantStatus || !strings.Contains(w.Body.String(), `"commitOutcome":"`+wantOutcome+`"`) || strings.Contains(w.Body.String(), `"revokedCount"`) || strings.Contains(w.Body.String(), `"propagation"`) || strings.Contains(w.Body.String(), `"revoked":true`) {
				t.Fatal("unvalidated/noncommit result disclosed count or changed classification", w.Code, w.Body.String())
			}
			var response map[string]any
			if json.Unmarshal(w.Body.Bytes(), &response) != nil {
				t.Fatal("non-JSON result")
			}
			if wantOutcome == "none" && response["commandID"] != nil || wantOutcome != "none" && response["commandID"] != string(o.last.CommandID) {
				t.Fatal("unsafe or missing original command observation")
			}
		})
	}
}

func TestTrustedDeviceRevokeHTTPRejectsAlternativeCustody(t *testing.T) {
	for _, mode := range []string{"null-device", "empty-device", "invalid-device", "extra", "duplicate", "key-body", "key-header", "authorization", "query", "trailer", "missing-cookie", "csrf", "origin", "wrong-method", "wrong-path", "foreign-session", "foreign-subject", "foreign-tenant", "wrong-version", "wrong-action", "wrong-purpose", "recovery-code", "expired-proof", "freshness-boundary"} {
		t.Run(mode, func(t *testing.T) {
			c, o, _, clock, r := trustedDeviceRevokeFixture(t)
			body := `{"commandID":"` + string(o.result.CommandID) + `","proofID":"` + string(o.proof.Proof.ID) + `"`
			switch mode {
			case "null-device":
				body += `,"deviceID":null`
			case "empty-device":
				body += `,"deviceID":""`
			case "invalid-device":
				body += `,"deviceID":"invalid"`
			case "extra":
				body += `,"userID":"foreign"`
			case "duplicate":
				body += `,"proofID":"` + string(o.proof.Proof.ID) + `"`
			case "key-body":
				body += `,"idempotencyKey":"forbidden"`
			case "key-header":
				r.Header.Set("Idempotency-Key", "forbidden")
			case "authorization":
				r.Header.Set("Authorization", "Bearer forbidden")
			case "query":
				r.URL.RawQuery = "mode=all"
			case "trailer":
				r.Trailer = http.Header{"Extra": []string{"value"}}
			case "missing-cookie":
				r.Header.Del("Cookie")
			case "csrf":
				r.Header.Del("X-CSRF-Token")
			case "origin":
				r.Header.Set("Origin", "https://foreign.example")
			case "wrong-method":
				r.Method = http.MethodGet
			case "wrong-path":
				r.URL.Path += "/"
			case "foreign-session":
				o.proof.SessionID = "other"
			case "foreign-subject":
				o.proof.Proof.Subject = "foreign"
			case "foreign-tenant":
				o.proof.Proof.Tenant = "foreign"
			case "wrong-version":
				o.proof.SessionVersion++
			case "wrong-action":
				o.proof.Action = "identity.mfa.recovery-regenerate"
			case "wrong-purpose":
				o.proof.Proof.Purpose = "identity.mfa.recovery-regenerate"
			case "recovery-code":
				o.proof.Proof.Method = "recovery-code"
			case "expired-proof":
				o.proof.Proof.IssuedAt = clock.now.Add(-2 * time.Minute)
				o.proof.Proof.ExpiresAt = clock.now.Add(-time.Minute)
			case "freshness-boundary":
				o.proof.Proof.IssuedAt = clock.now.Add(-c.MaximumAge)
			}
			body += `}`
			r.Body, r.ContentLength = ioBody(body), int64(len(body))
			r.RequestURI = r.URL.RequestURI()
			h, err := NewTrustedDeviceRevokeHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code == 200 || o.calls != 0 || strings.Contains(w.Body.String(), `"revokedCount"`) {
				t.Fatal("alternative custody reached native mutation", mode, w.Code)
			}
		})
	}
}

type trustedDeviceRevokeRate struct {
	strictRate
	requests []rate.AtomicBatchRequest
	err      error
	after    func()
}

func (s *trustedDeviceRevokeRate) AdmitAtomicStrict(ctx context.Context, r rate.AtomicBatchRequest) (rate.AtomicBatchDecision, error) {
	s.requests = append(s.requests, r)
	if s.after != nil {
		s.after()
	}
	if s.err != nil {
		return rate.AtomicBatchDecision{}, s.err
	}
	return s.strictRate.AdmitAtomicStrict(ctx, r)
}

func TestTrustedDeviceRevokeHTTPConservesRateDebitAndDeadline(t *testing.T) {
	for _, mode := range []string{"retry", "unavailable", "cancel", "source-expired", "admission-expired"} {
		t.Run(mode, func(t *testing.T) {
			c, o, _, clock, r := trustedDeviceRevokeFixture(t)
			backend := &trustedDeviceRevokeRate{}
			limiter, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{Shared: backend, Namespace: "trusted-device-revoke-test", Key: [32]byte{1}, Now: clock.Now, MaximumDuration: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { limiter.Close() })
			c.Rate = limiter
			switch mode {
			case "unavailable":
				backend.err = errors.New("synthetic rate unavailable")
			case "cancel":
				ctx, cancel := context.WithCancel(r.Context())
				defer cancel()
				r = r.WithContext(ctx)
				backend.after = cancel
			case "source-expired":
				c.MaximumAge = 10 * time.Second
				o.after = func() { clock.now = clock.now.Add(c.MaximumAge) }
			case "admission-expired":
				c.MaximumAge = 10 * time.Second
				backend.after = func() { clock.now = clock.now.Add(c.MaximumAge) }
			}
			h, err := NewTrustedDeviceRevokeHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(r.Body)
			attempts := 1
			if mode == "retry" {
				attempts = 2
			}
			for range attempts {
				r.Body = ioBody(string(body))
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if mode == "retry" {
					if w.Code != 200 {
						t.Fatal("exact retry lost original quota custody", w.Code)
					}
				} else if w.Code == 200 || o.calls != 0 {
					t.Fatal("failed/expired admission reached mutation", mode, w.Code)
				}
			}
			if mode == "retry" && (len(backend.requests) != 2 || backend.requests[0].CommandID != backend.requests[1].CommandID || o.last.FactorProof.IssuedAt != o.proof.Proof.IssuedAt || o.last.FactorProof.ExpiresAt != o.proof.Proof.ExpiresAt) {
				t.Fatal("transport renewed proof or allocated another retry debit")
			}
			if mode == "source-expired" && len(backend.requests) != 0 {
				t.Fatal("expired original source reached quotas")
			}
		})
	}
}

func TestTrustedDeviceRevokeHTTPRedactsBorrowedCustody(t *testing.T) {
	c, o, _, _, _ := trustedDeviceRevokeFixture(t)
	for _, value := range []any{c, trustedDeviceRevokeState{request: o.last}} {
		if data, err := json.Marshal(value); err == nil || len(data) != 0 {
			t.Fatal("implicit custody serialization succeeded")
		}
		if text := fmt.Sprintf("%+v", value); !strings.Contains(text, "(redacted)") || strings.Contains(text, string(o.proof.Proof.ID)) {
			t.Fatal("diagnostics traversed borrowed custody")
		}
	}
}
