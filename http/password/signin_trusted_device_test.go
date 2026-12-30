package passwordhttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
	"github.com/felixge/httpsnoop"
)

func TestTrustedDeviceSigninCannotDeliverOnDenialOrUnknownOutcome(t *testing.T) {
	for _, tc := range []struct {
		name                string
		cookies             []string
		outcome             identity.CommitOutcome
		failure             error
		status, completions int
		challenge           bool
	}{
		{name: "absent retains TOTP", status: http.StatusOK, challenge: true},
		{name: "malformed rejected before primary", cookies: []string{"not-a-device"}, status: http.StatusBadRequest},
		{name: "duplicate rejected before primary", cookies: []string{strings.Repeat("A", 43), strings.Repeat("A", 43)}, status: http.StatusBadRequest},
		{name: "known denial", cookies: []string{strings.Repeat("A", 43)}, failure: identity.ForbiddenError{}, status: http.StatusForbidden, completions: 1},
		{name: "unknown completion", cookies: []string{strings.Repeat("A", 43)}, outcome: identity.CommitOutcomeUnknown, status: http.StatusServiceUnavailable, completions: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, c, primary, browser := newSignin(t)
			c.MFAContinuation = true
			challenge := signinTrustedDeviceChallenge(t, c, primary)
			calls := 0
			c.Service = mustSelectTrustedDeviceSignin(t, primary, func(_ context.Context, req passwordhttp.TrustedDeviceSigninRequest) (passwordhttp.TrustedDeviceSigninResult, error) {
				calls++
				if req.TenantID != primary.last.TenantID || req.PreAuthID != primary.last.PreAuthID || req.Cookie.Token() != primary.last.Cookie.Token() || req.ContinuationID != challenge.ID || req.DeviceToken == (session.Token{}) || req.Origin != primary.last.Origin || req.Network != primary.last.Network || req.Proof.ValidateBounds(32, 4096) != nil {
					t.Fatal("device completion lost original password and browser custody")
				}
				return passwordhttp.TrustedDeviceSigninResult{Session: session.IssueResult{CommandID: req.CommandID, CommitOutcome: tc.outcome}}, tc.failure
			})
			r := signinRequest(f, browser)
			for _, cookie := range tc.cookies {
				r.AddCookie(&http.Cookie{Name: "__Host-identity_trusted_device", Value: cookie})
			}
			out := serveSignin(t, c, r)
			var body passwordhttp.SigninResponse
			if err := json.Unmarshal(out.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if out.Code != tc.status || calls != tc.completions || body.SignedIn || body.ChallengeRequired != tc.challenge || (out.Header().Get("X-MFA-Token") != "") != tc.challenge || out.Header().Get("Set-Cookie") != "" || out.Header().Get("X-CSRF-Token") != "" {
				t.Fatalf("unsafe or missing device decision: status=%d completion=%d challenge=%t", out.Code, calls, body.ChallengeRequired)
			}
			if tc.status == http.StatusBadRequest && primary.calls != 0 {
				t.Fatal("ambiguous custody reached native password work")
			}
		})
	}
}

func TestTrustedDeviceSigninCommitsOneCredentialTuple(t *testing.T) {
	for _, name := range []string{"fresh", "expired before headers", "foreign original", "unselected"} {
		t.Run(name, func(t *testing.T) {
			f, c, primary, browser := newSignin(t)
			c.MFAContinuation = true
			signinTrustedDeviceChallenge(t, c, primary)
			at := c.Now()
			c.Now = func() time.Time { return at }
			delivered, expires := at.Add(15*time.Second), at.Add(24*time.Hour)
			if name != "unselected" {
				c.Service = mustSelectTrustedDeviceSignin(t, primary, func(_ context.Context, req passwordhttp.TrustedDeviceSigninRequest) (passwordhttp.TrustedDeviceSigninResult, error) {
					if name == "foreign original" {
						req.PrimaryCommandID = "CQkJCQkJCQkJCQkJCQkJCQ"
					}
					return issuedTrustedDeviceSignin(t, f, c, req, delivered, expires), nil
				})
			}
			middleware := []identityhttp.MiddlewareDescriptor{{Owner: "identity/password", Middleware: identityhttp.Middleware{Name: "test-commit", Phase: identityhttp.MiddlewareBeforeHandler, Order: 1, Handler: func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					proxy := httpsnoop.Wrap(w, httpsnoop.Hooks{WriteHeader: func(write httpsnoop.WriteHeaderFunc) httpsnoop.WriteHeaderFunc {
						return func(status int) {
							if name == "expired before headers" {
								at = delivered
							}
							w.Header().Add("Set-Cookie", "unexpected=value")
							w.Header().Set("X-MFA-Token", "not-owner-issued")
							write(status)
						}
					}})
					next.ServeHTTP(proxy, r)
				})
			}}}}
			feature, err := passwordhttp.NewSigninFeatureWithMiddleware(c, middleware)
			if err != nil {
				t.Fatal(err)
			}
			h, doc, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Device signin", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(doc.JSON(), []byte("PasswordSigninTrustedDevice")) != (name != "unselected") {
				t.Fatal("remembered-device wire selection diverged from the actual route")
			}
			r := signinRequest(f, browser)
			r.AddCookie(&http.Cookie{Name: "__Host-identity_trusted_device", Value: strings.Repeat("A", 43)})
			out := httptest.NewRecorder()
			h.ServeHTTP(out, r)
			var body passwordhttp.SigninResponse
			if err := json.Unmarshal(out.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			verifyTrustedDeviceSigninWire(t, doc.JSON(), out.Code, out.Body.Bytes())
			response := out.Result()
			defer response.Body.Close()
			cookies := response.Cookies()
			switch name {
			case "fresh":
				if out.Code != http.StatusOK || !body.SignedIn || body.ChallengeRequired || body.Recovery != nil || len(cookies) != 2 || cookies[0].Name != "__Host-identity_session" || cookies[1].Name != "__Host-identity_trusted_device" || !cookies[1].Expires.Equal(expires) || out.Header().Get("X-CSRF-Token") == "" || out.Header().Get("X-MFA-Token") != "" {
					t.Fatal("original device and session did not commit as one protected tuple", out.Code)
				}
			case "unselected":
				if out.Code != http.StatusOK || body.SignedIn || !body.ChallengeRequired || len(cookies) != 0 || out.Header().Get("X-CSRF-Token") != "" || out.Header().Get("X-MFA-Token") == "" || out.Header().Get("X-MFA-Token") == "not-owner-issued" {
					t.Fatal("unselected signin did not retain original TOTP custody", out.Code)
				}
			default:
				if out.Code != http.StatusServiceUnavailable || body.SignedIn || body.ChallengeRequired || len(cookies) != 0 || out.Header().Get("X-CSRF-Token") != "" || out.Header().Get("X-MFA-Token") != "" {
					t.Fatal("invalid or expired device result disclosed credential custody", out.Code)
				}
			}
		})
	}
}

func verifyTrustedDeviceSigninWire(t *testing.T, wire []byte, status int, body []byte) {
	t.Helper()
	parsed, err := openapi.ParseJSON(t.Context(), bytes.NewReader(wire), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	node := parsed.Raw()
	for _, key := range []string{"paths", "/v1/password/signin", "post", "responses", strconv.Itoa(status), "content", "application/json", "schema"} {
		var found bool
		node, found = node.Lookup(key)
		if !found {
			t.Fatal("missing selected signin wire field", key)
		}
	}
	instance, err := parse.JSON(t.Context(), bytes.NewReader(body), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	report, err := validate.SchemaInstance(t.Context(), parsed, node, instance, validate.InstanceOptions{Direction: validate.DirectionResponse})
	if err != nil || !report.Valid() {
		t.Fatalf("actual signin response does not match the selected wire definition: %v %+v", err, report.Diagnostics())
	}
}

func issuedTrustedDeviceSignin(t *testing.T, f *changeFixture, c passwordhttp.SigninConfig, req passwordhttp.TrustedDeviceSigninRequest, until, expires time.Time) passwordhttp.TrustedDeviceSigninResult {
	t.Helper()
	spec, err := f.reader.observation.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	authority, err := spec.Authority.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	authority.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "factor", Version: 1}}
	spec.Authority, err = session.NewAuthoritySnapshot(authority)
	if err != nil {
		t.Fatal(err)
	}
	now := c.Now()
	spec.IssuedAt, spec.LastActivityAt = now, now
	spec.Authentication.Kind = session.AuthenticationTrustedDevice
	spec.Authentication.Proof.ID, spec.Authentication.Proof.Purpose = auth.ProofID(req.PrimaryCommandID), session.PasswordMFAPrimaryPurpose
	remember, err := spec.Remember.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	meta, err := session.NewTrustedDeviceAuthentication(session.TrustedDeviceAuthenticationSpec{
		TenantID: spec.TenantID, UserID: spec.UserID, CommandID: req.CommandID, PrimaryCommandID: req.PrimaryCommandID, ContinuationID: req.ContinuationID,
		ContinuationScopeDigest: [32]byte{1}, ContinuationVersion: 1, DeviceID: "BQUFBQUFBQUFBQUFBQUFBQ", DeviceOriginCommandID: "BgYGBgYGBgYGBgYGBgYGBg", DeviceVersion: 1,
		FactorID: "BwcHBwcHBwcHBwcHBwcHBw", EnrollmentVersion: 1, FactorAuthorityVersion: 1, CheckedAt: now, ValidUntil: until,
		Remember: remember,
	})
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := session.NewDigestKey(1, make([]byte, 32))
	spec.Lookup, err = token.Digest(key, string(spec.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	csrfKey, _ := session.NewCSRFKey(1, make([]byte, 32))
	state, err := csrf.Digest(csrfKey, session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version})
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithTrustedDeviceAndCSRF(spec, meta, state)
	if err != nil {
		t.Fatal(err)
	}
	attrs, err := c.SessionCookie.Attributes(spec.Remember, now, spec.IssuedAt.Add(spec.Remember.AbsoluteTTL()))
	if err != nil {
		t.Fatal(err)
	}
	successor, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	return passwordhttp.TrustedDeviceSigninResult{Session: session.IssueResult{CommandID: req.CommandID, CommitOutcome: identity.CommitOutcomeCommitted, Session: record, Token: token, Cookie: attrs, DeliveryValidUntil: until}, CSRFToken: csrf, Successor: successor, SuccessorExpiresAt: expires}
}

func mustSelectTrustedDeviceSignin(t *testing.T, primary passwordhttp.SigninService, complete passwordhttp.TrustedDeviceSigninOwner) passwordhttp.SigninService {
	t.Helper()
	selected, err := passwordhttp.WithTrustedDeviceSignin(primary, complete)
	if err != nil {
		t.Fatal(err)
	}
	return selected
}

func signinTrustedDeviceChallenge(t *testing.T, c passwordhttp.SigninConfig, owner *signinWork) password.MFAChallengeResult {
	t.Helper()
	now := c.Now()
	signer, err := capability.NewHMACSHA256Signer("test", []byte(strings.Repeat("x", 32)))
	if err != nil {
		t.Fatal(err)
	}
	const challengeID = "AwMDAwMDAwMDAwMDAwMDAw"
	wire, err := capability.Issue(t.Context(), capability.Payload{Version: 1, ID: challengeID, Issuer: "https://issuer.test", Tenant: "tenant-a", Subject: "user-a", Audiences: []string{c.Audience}, Resource: "identity.mfa/user-a", Operation: "identity.mfa.complete", IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(time.Minute), MaxUses: 1}, signer, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	proof, err := capability.ParseProof(wire, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	challenge := password.MFAChallengeResult{ID: challengeID, Proof: proof, Method: "totp", ExpiresAt: now.Add(time.Minute)}
	owner.result.State = auth.SignInStateChallengeRequired
	owner.result.Issuance.CommitOutcome = identity.CommitOutcomeCommitted
	owner.result.Challenge = challenge
	return challenge
}

// Once the device command is minted the owner may commit it, so a cancelled,
// failed, mismatched or zero-outcome completion answers exactly "unknown"
// with the minted command, never "none" or an owner-supplied command.
func TestTrustedDeviceSigninPossibleCommitAnswersUnknown(t *testing.T) {
	const foreign identity.CommandID = "CQkJCQkJCQkJCQkJCQkJCQ"
	for _, tc := range []struct {
		name     string
		complete func(context.Context, passwordhttp.TrustedDeviceSigninRequest) (passwordhttp.TrustedDeviceSigninResult, error)
	}{
		{"cancel", func(ctx context.Context, req passwordhttp.TrustedDeviceSigninRequest) (passwordhttp.TrustedDeviceSigninResult, error) {
			<-ctx.Done()
			return passwordhttp.TrustedDeviceSigninResult{}, ctx.Err()
		}},
		{"owner-error", func(context.Context, passwordhttp.TrustedDeviceSigninRequest) (passwordhttp.TrustedDeviceSigninResult, error) {
			return passwordhttp.TrustedDeviceSigninResult{}, identity.UnavailableError{}
		}},
		{"mismatched-command", func(context.Context, passwordhttp.TrustedDeviceSigninRequest) (passwordhttp.TrustedDeviceSigninResult, error) {
			return passwordhttp.TrustedDeviceSigninResult{Session: session.IssueResult{CommandID: foreign, CommitOutcome: identity.CommitOutcomeCommitted}}, nil
		}},
		{"zero-outcome", func(_ context.Context, req passwordhttp.TrustedDeviceSigninRequest) (passwordhttp.TrustedDeviceSigninResult, error) {
			return passwordhttp.TrustedDeviceSigninResult{Session: session.IssueResult{CommandID: req.CommandID}}, nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, c, primary, browser := newSignin(t)
			c.MFAContinuation = true
			signinTrustedDeviceChallenge(t, c, primary)
			var minted identity.CommandID
			c.Service = mustSelectTrustedDeviceSignin(t, primary, func(ctx context.Context, req passwordhttp.TrustedDeviceSigninRequest) (passwordhttp.TrustedDeviceSigninResult, error) {
				minted = req.CommandID
				return tc.complete(ctx, req)
			})
			r := signinRequest(f, browser)
			r.AddCookie(&http.Cookie{Name: "__Host-identity_trusted_device", Value: strings.Repeat("A", 43)})
			out := serveSignin(t, c, r)
			var body map[string]any
			if err := json.Unmarshal(out.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if minted == "" || out.Code != http.StatusServiceUnavailable || body["commitOutcome"] != "unknown" || body["commandID"] != string(minted) || body["signedIn"] == true || strings.Contains(out.Body.String(), string(foreign)) {
				t.Fatal("a possibly committed device completion answered other than unknown with the minted command", out.Code, body)
			}
		})
	}
}
