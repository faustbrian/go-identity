package otphttp_test

import (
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

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
)

// emailOTPOwner is one programmable owner for the verification and change
// profiles. Every answer is set per row; calls counts the owner mutations.
type emailOTPOwner struct {
	record         session.Session
	sessionErr     error
	destination    otp.DestinationInput
	destinationErr error
	challengeUser  identity.UserID
	challengeErr   error
	badTarget      bool
	send           otp.SendResult
	sendErr        error
	verify         otp.EmailVerifyResult
	verifyErr      error
	change         otp.EmailChangeResult
	changeErr      error
	calls          int
}

func (o *emailOTPOwner) EmailVerificationSession(
	context.Context,
	identity.TenantID,
	otp.SendFlow,
) (session.Session, error) {
	return o.record, o.sessionErr
}

func (o *emailOTPOwner) EmailChangeSession(
	context.Context,
	identity.TenantID,
	otp.SendFlow,
) (session.Session, error) {
	return o.record, o.sessionErr
}

func (o *emailOTPOwner) EmailVerificationSendDestination(
	context.Context,
	otp.EmailVerificationSendRequest,
) (otp.DestinationInput, error) {
	return o.destination, o.destinationErr
}

func (o *emailOTPOwner) EmailChangeSendDestination(
	context.Context,
	otp.EmailChangeRequest,
) (otp.DestinationInput, error) {
	return o.destination, o.destinationErr
}

func (o *emailOTPOwner) EmailVerificationChallenge(
	context.Context,
	otp.EmailVerifyRequest,
) (otp.EmailVerificationChallenge, error) {
	if o.challengeErr != nil {
		return otp.EmailVerificationChallenge{}, o.challengeErr
	}
	if o.badTarget {
		return otp.EmailVerificationChallenge{
			UserID:   o.challengeUser,
			Lifetime: time.Minute,
		}, nil
	}
	target, _ := otp.NewEmailVerificationTarget(
		otp.EmailVerificationTargetSpec{
			IdentifierID:        "address-a",
			IdentifierVersion:   1,
			VerificationVersion: 1,
			FactorVersion:       1,
		},
	)
	return otp.EmailVerificationChallenge{
		UserID:   o.challengeUser,
		Target:   target,
		Lifetime: time.Minute,
	}, nil
}

func (o *emailOTPOwner) EmailChangeChallenge(
	context.Context,
	otp.EmailChangeConfirmRequest,
) (otp.EmailChangeChallenge, error) {
	if o.challengeErr != nil {
		return otp.EmailChangeChallenge{}, o.challengeErr
	}
	if o.badTarget {
		return otp.EmailChangeChallenge{UserID: o.challengeUser, Lifetime: time.Minute}, nil
	}
	origin, _ := identity.NewCommandID()
	target, _ := otp.NewEmailChangeTarget(
		otp.EmailChangeTargetSpec{
			OriginCommandID:     origin,
			OriginOutputDigest:  [32]byte{1},
			IdentifierID:        "address-a",
			IdentifierVersion:   1,
			VerificationVersion: 1,
			FactorVersion:       1,
		},
	)
	return otp.EmailChangeChallenge{
		UserID:   o.challengeUser,
		Target:   target,
		Lifetime: time.Minute,
	}, nil
}

func (o *emailOTPOwner) SendEmailVerification(
	context.Context,
	otp.EmailVerificationSendRequest,
) (otp.SendResult, error) {
	o.calls++
	return o.send, o.sendErr
}

func (o *emailOTPOwner) EmailChangeRequest(
	context.Context,
	otp.EmailChangeRequest,
) (otp.SendResult, error) {
	o.calls++
	return o.send, o.sendErr
}

func (o *emailOTPOwner) EmailVerify(
	context.Context,
	otp.EmailVerifyRequest,
) (otp.EmailVerifyResult, error) {
	o.calls++
	return o.verify, o.verifyErr
}

func (o *emailOTPOwner) RecoverEmailVerify(
	context.Context,
	otp.EmailVerifyRecoveryRequest,
) (otp.EmailVerifyResult, error) {
	o.calls++
	return o.verify, o.verifyErr
}

func (o *emailOTPOwner) EmailChangeConfirm(
	context.Context,
	otp.EmailChangeConfirmRequest,
) (otp.EmailChangeResult, error) {
	o.calls++
	return o.change, o.changeErr
}

func (o *emailOTPOwner) RecoverEmailChange(
	context.Context,
	otp.EmailChangeRecoveryRequest,
) (otp.EmailChangeResult, error) {
	o.calls++
	return o.change, o.changeErr
}

// emailOTPHarness holds one authenticated session, its synchronizer and the
// trusted transport configuration shared by all six email OTP routes.
type emailOTPHarness struct {
	t            *testing.T
	verification otphttp.EmailVerificationConfig
	change       otphttp.EmailChangeConfig
	owner        *emailOTPOwner
	device       *http.Request
	csrf         string
	spec         session.SessionSpec
	csrfKey      session.CSRFKey
	recovery     otp.CheckRecoveryBindings
	body         [3]string
}

func newEmailOTPHarness(t *testing.T) *emailOTPHarness {
	t.Helper()
	base, _, device := sendFixture(t)
	now := base.Now()
	csrfKey, err := session.NewCSRFKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	lookup, _ := session.NewDigestKey(1, make([]byte, 32))
	token, _ := session.NewToken(32)
	digest, _ := token.Digest(lookup, "tenant-a")
	binding := func(key string) session.AuthorityBinding {
		return session.AuthorityBinding{ScopeKey: key, Version: 1}
	}
	authority, err := session.NewAuthoritySnapshot(
		session.AuthoritySnapshotSpec{
			Global:        binding("global"),
			Tenant:        binding("tenant"),
			User:          binding("user"),
			Identifier:    binding("identifier"),
			Credential:    binding("credential"),
			SessionFamily: binding("family"),
			Session:       binding("session"),
			Authorization: binding("authorization"),
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	remember, _ := session.ResolveRememberPolicy(
		session.BrowserSession,
		session.LifetimeConfig{
			Default:      session.BrowserSession,
			AbsoluteTTL:  time.Hour,
			IdleTTL:      30 * time.Minute,
			RefreshAfter: time.Minute,
			FreshFor:     15 * time.Minute,
		},
	)
	proof := auth.Proof{
		ID:        "abcdefghijklmnopqrstuv",
		Tenant:    "tenant-a",
		Subject:   "user-a",
		Method:    "password",
		Assurance: auth.AssuranceSingleFactor,
		Purpose:   "session-issue",
		Audience:  "identity-service",
		IssuedAt:  now.Add(-time.Minute),
		ExpiresAt: now.Add(time.Minute),
	}
	spec := session.SessionSpec{
		SessionID:      "session-a",
		FamilyID:       "family-a",
		TenantID:       "tenant-a",
		UserID:         "user-a",
		Audience:       "identity-service",
		Version:        1,
		FamilyVersion:  1,
		Remember:       remember,
		Authority:      authority,
		Lookup:         digest,
		IssuedAt:       now.Add(-time.Minute),
		LastActivityAt: now.Add(-time.Minute),
		Authentication: session.AuthenticationMetadata{
			Kind:              session.AuthenticationVerified,
			Proof:             proof,
			ProofVersion:      1,
			CredentialID:      "password-a",
			CredentialVersion: 1,
		},
	}
	h := &emailOTPHarness{t: t, device: device, spec: spec, csrfKey: csrfKey}
	h.session(spec)
	_, rateOwner, _ := fixture(t)
	backend := &emailVerificationFuzzRate{&shared{rateOwner.backend}}
	verification, err := identityhttp.NewChallengeVerificationRateLimiter(
		identityhttp.ChallengeVerificationRateConfig{
			Shared:          backend,
			Namespace:       "email-otp-routes",
			Key:             [32]byte{1},
			Now:             base.Now,
			MaximumDuration: base.MaximumDuration,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(
		func() {
			_ = verification.Close()
		},
	)
	request, err := identityhttp.NewKeyedSecretRateLimiter(
		identityhttp.KeyedSecretRateConfig{
			Shared:          backend,
			Namespace:       "email-otp-routes",
			Key:             [32]byte{1},
			Now:             base.Now,
			MaximumDuration: base.MaximumDuration,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(
		func() {
			_ = request.Close()
		},
	)
	base.Network.Limits.MaximumFields = 64
	cookie, _ := session.NewCookiePolicy(
		session.CookieConfig{
			Name:     "__Host-identity_session",
			SameSite: http.SameSiteLaxMode,
		},
	)
	h.owner.destination, _ = otp.NewDestinationInput("pending@example.test")
	h.owner.challengeUser = "user-a"
	h.verification = otphttp.EmailVerificationConfig{
		Network:          base.Network,
		Service:          h.owner,
		Source:           h.owner,
		DeliveryRate:     base.Rate,
		VerificationRate: verification,
		Cookie:           cookie,
		Origin:           base.Origin,
		CSRFKeys:         []session.CSRFKey{csrfKey},
		Device:           base.Device,
		PolicyRevision:   base.PolicyRevision,
		Now:              base.Now,
		MaximumDuration:  base.MaximumDuration,
	}
	h.change = otphttp.EmailChangeConfig{
		Network:          base.Network,
		Service:          h.owner,
		Source:           h.owner,
		RequestRate:      request,
		VerificationRate: verification,
		Cookie:           cookie,
		Origin:           base.Origin,
		CSRFKeys:         []session.CSRFKey{csrfKey},
		Device:           base.Device,
		PolicyRevision:   base.PolicyRevision,
		Now:              base.Now,
		MaximumDuration:  base.MaximumDuration,
	}
	send, _ := identity.NewCommandID()
	attempt, _ := identity.NewCommandID()
	h.recovery = otp.CheckRecoveryBindings{
		SendCommandID: send,
		Attempt: otp.AttemptRecoveryIdentity{
			CommandID:             attempt,
			TenantID:              "tenant-a",
			AttemptID:             "AQEBAQEBAQEBAQEBAQEBAQ",
			Fingerprint:           "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI",
			FingerprintKeyVersion: 1,
		},
		ExpectedVersion:  1,
		DigestKeyVersion: 1,
		ScopeDigest:      [32]byte{1},
	}
	recovery, _ := json.Marshal(
		map[string]any{"flowID": "session-a", "recovery": wireRecovery(h.recovery)},
	)
	h.body = [3]string{
		`{"flowID":"session-a","addressID":"address-a","addressVersion":1}`,
		`{"flowID":"session-a","sendCommandID":"` + string(send) + `","code":"123456"}`,
		string(recovery),
	}
	return h
}

// session installs a fresh owner holding spec with a stored synchronizer and
// returns that synchronizer's wire form.
func (h *emailOTPHarness) session(spec session.SessionSpec) string {
	h.t.Helper()
	csrf, _ := session.NewCSRFToken()
	state, err := csrf.Digest(
		h.csrfKey,
		session.CSRFBinding{
			TenantID:       spec.TenantID,
			SessionID:      spec.SessionID,
			SessionVersion: spec.Version,
		},
	)
	if err != nil {
		h.t.Fatal(err)
	}
	record, err := session.NewSessionWithCSRF(spec, state)
	if err != nil {
		h.t.Fatal(err)
	}
	if h.owner == nil {
		h.owner = &emailOTPOwner{}
	}
	h.owner.record = record
	h.csrf, _ = csrf.Reveal()
	return h.csrf
}

func wireRecovery(b otp.CheckRecoveryBindings) otphttp.SigninRecovery {
	return otphttp.SigninRecovery{
		SendCommandID: b.SendCommandID,
		Attempt: otphttp.SigninAttempt{
			CommandID:             b.Attempt.CommandID,
			TenantID:              b.Attempt.TenantID,
			AttemptID:             string(b.Attempt.AttemptID),
			Fingerprint:           string(b.Attempt.Fingerprint),
			FingerprintKeyVersion: b.Attempt.FingerprintKeyVersion,
		},
		ExpectedVersion:  b.ExpectedVersion,
		DigestKeyVersion: b.DigestKeyVersion,
		ScopeDigest:      b.ScopeDigest,
	}
}

var emailOTPPaths = [2][3]string{
	{"/v1/otp/send", "/v1/otp/email-verify", "/v1/otp/email-verify/recover"},
	{
		"/v1/otp/email-change-request",
		"/v1/otp/email-change-confirm",
		"/v1/otp/email-change-confirm/recover",
	},
}

func (h *emailOTPHarness) handler(change bool, mode int) http.Handler {
	h.t.Helper()
	var out http.Handler
	var err error
	if change {
		out, err = [...]func(
			otphttp.EmailChangeConfig,
		) (
			http.Handler,
			error,
		){
			otphttp.NewEmailChangeRequestHandler,
			otphttp.NewEmailChangeConfirmHandler,
			otphttp.NewEmailChangeRecoveryHandler,
		}[mode](h.change)
	} else {
		out, err = [...]func(
			otphttp.EmailVerificationConfig,
		) (
			http.Handler,
			error,
		){
			otphttp.NewEmailVerificationSendHandler,
			otphttp.NewEmailVerifyHandler,
			otphttp.NewEmailVerifyRecoveryHandler,
		}[mode](h.verification)
	}
	if err != nil {
		h.t.Fatal(err)
	}
	return out
}

// request builds the exact valid request for one route; edit adjusts it.
func (h *emailOTPHarness) request(
	change bool,
	mode int,
	body string,
	edit func(*http.Request),
) *http.Request {
	r := h.device.Clone(h.t.Context())
	if change && mode == 0 {
		body = `{"flowID":"session-a","addressID":"address-a","originCommandID":"AQEBAQEBAQEBAQEBAQEBAQ"}`
	}
	r.Body, r.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
	r.URL.Path = emailOTPPaths[map[bool]int{false: 0, true: 1}[change]][mode]
	r.RequestURI = r.URL.RequestURI()
	r.Header.Del("Cookie")
	r.Header.Del("Idempotency-Key")
	if mode == 0 {
		for _, c := range h.device.Cookies() {
			if c.Name == "__Host-identity_device" {
				r.AddCookie(c)
			}
		}
		r.Header.Set("Idempotency-Key", "email-otp-route")
	}
	r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: strings.Repeat("A", 43)})
	r.Header.Set("X-CSRF-Token", h.csrf)
	if edit != nil {
		edit(r)
	}
	return r
}

type emailOTPReply struct {
	Accepted       bool                    `json:"accepted"`
	Verified       *bool                   `json:"verified"`
	Changed        *bool                   `json:"changed"`
	CommandID      identity.CommandID      `json:"commandID"`
	CommitOutcome  string                  `json:"commitOutcome"`
	AddressID      identity.IdentifierID   `json:"addressID"`
	AddressVersion uint64                  `json:"addressVersion"`
	Recovery       *otphttp.SigninRecovery `json:"recovery"`
	Error          string                  `json:"error"`
}

func (h *emailOTPHarness) serve(
	change bool,
	mode int,
	edit func(*http.Request),
) (int, emailOTPReply, http.Header) {
	h.t.Helper()
	w := httptest.NewRecorder()
	h.handler(change, mode).ServeHTTP(w, h.request(change, mode, h.body[mode], edit))
	var out emailOTPReply
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		h.t.Fatal("non-JSON email OTP response", w.Code, w.Body.String())
	}
	if len(w.Result().Cookies()) != 0 || w.Header().Get("Cache-Control") != "no-store" {
		h.t.Fatal("email OTP response set a cookie or was cacheable")
	}
	if change && out.Verified != nil || !change && out.Changed != nil {
		h.t.Fatal("email OTP response used the other profile's shape", w.Body.String())
	}
	return w.Code, out, w.Header()
}

func (h *emailOTPHarness) projection(
	primary bool,
	identifierVersion, verificationVersion uint64,
	verified bool,
) identity.IdentifierProjection {
	h.t.Helper()
	now := h.verification.Now()
	state := identity.VerificationPending
	verifiedAt := time.Time{}
	if verified {
		state, verifiedAt = identity.VerificationVerified, now.Add(-time.Second)
	}
	p, err := identity.NewIdentifierProjection(
		identity.IdentifierProjectionSpec{
			TenantID:     "tenant-a",
			UserID:       "user-a",
			IdentifierID: "address-a",
			ObservedAt:   now,
			Values:       identity.IdentifierValuesOmitted,
			State: identity.IdentifierState{
				User: identity.User{
					ID:       "user-a",
					TenantID: "tenant-a",
					Status:   identity.StatusActive,
					Version:  3,
				},
				AuthorityVersion: 2,
				Identifiers: []identity.Identifier{
					{
						ID:             "address-a",
						UserID:         "user-a",
						Kind:           identity.IdentifierEmail,
						CanonicalValue: "pending@example.test",
						Verified:       verified,
						Primary:        primary,
						Version:        identifierVersion,
					},
				},
				Verifications: []identity.Verification{
					{
						IdentifierID: "address-a",
						State:        state,
						VerifiedAt:   verifiedAt,
						Version:      verificationVersion,
					},
				},
			},
		},
	)
	if err != nil {
		h.t.Fatal(err)
	}
	return p
}

func (h *emailOTPHarness) completion(change bool) {
	h.t.Helper()
	command, _ := identity.NewCommandID()
	b := h.recovery
	b.Attempt.CommandID = command
	verify, _ := otp.NewEmailVerifyRecovery(b)
	h.owner.verify = otp.EmailVerifyResult{
		CommandID: command,
		Outcome:   identity.CommitOutcomeCommitted,
		Address:   h.projection(change, 2, 2, true),
		Recovery:  verify,
	}
	changed, _ := otp.NewEmailChangeRecovery(b)
	h.owner.change = otp.EmailChangeResult{
		CommandID: command,
		Outcome:   identity.CommitOutcomeCommitted,
		Address:   h.projection(change, 2, 2, true),
		Recovery:  changed,
	}
}

func (h *emailOTPHarness) replay(outcome identity.CommitOutcome) {
	verify, _ := otp.NewEmailVerifyRecovery(h.recovery)
	h.owner.verify = otp.EmailVerifyResult{
		CommandID: h.recovery.Attempt.CommandID,
		Outcome:   outcome,
		Recovery:  verify,
		Replayed:  true,
	}
	changed, _ := otp.NewEmailChangeRecovery(h.recovery)
	h.owner.change = otp.EmailChangeResult{
		CommandID: h.recovery.Attempt.CommandID,
		Outcome:   outcome,
		Recovery:  changed,
		Replayed:  true,
	}
}

func TestEmailOTPRoutesAnswerExactSuccess(t *testing.T) {
	for _, change := range []bool{false, true} {
		h := newEmailOTPHarness(t)
		command, _ := identity.NewCommandID()
		h.owner.send = otp.SendResult{
			CommandID: command,
			Outcome:   identity.CommitOutcomeCommitted,
		}
		status, out, _ := h.serve(change, 0, nil)
		if status != 202 ||
			!out.Accepted ||
			out.CommandID != command ||
			out.CommitOutcome != "committed" ||
			out.Error != "" ||
			out.AddressID != "" ||
			out.Recovery != nil ||
			h.owner.calls != 1 {
			t.Fatal("send did not answer the exact acceptance", change, status, out)
		}
		h.completion(change)
		status, out, _ = h.serve(change, 1, nil)
		completed := out.Verified
		if change {
			completed = out.Changed
		}
		expected := wireRecovery(h.recovery)
		expected.Attempt.CommandID = h.owner.verify.CommandID
		if status != 200 ||
			out.Accepted ||
			completed == nil ||
			!*completed ||
			out.CommandID != h.owner.verify.CommandID ||
			out.CommitOutcome != "committed" ||
			out.AddressID != "address-a" ||
			out.AddressVersion != 2 ||
			out.Recovery == nil ||
			*out.Recovery != expected ||
			out.Error != "" {
			t.Fatal(
				"completion did not answer the exact verified address",
				change,
				status,
				out,
			)
		}
		for _, history := range []struct {
			outcome identity.CommitOutcome
			want    string
		}{
			{identity.CommitOutcomeCommitted, "committed"},
			{identity.CommitOutcomeNotCommitted, "not_committed"},
		} {
			outcome, want := history.outcome, history.want
			h.replay(outcome)
			status, out, _ = h.serve(change, 2, nil)
			if status != 200 ||
				out.CommandID != h.recovery.Attempt.CommandID ||
				out.CommitOutcome != want ||
				out.AddressID != "" ||
				out.Recovery == nil ||
				*out.Recovery != wireRecovery(h.recovery) ||
				out.Error != "" {
				t.Fatal(
					"recovery did not answer the exact original history",
					change,
					outcome,
					status,
					out,
				)
			}
		}
	}
}

func TestEmailOTPRoutesRefuseMalformedTransport(t *testing.T) {
	type row struct {
		name   string
		modes  []int
		edit   func(*http.Request)
		status int
		code   string
	}
	rows := []row{
		{
			"path",
			[]int{0, 1, 2},
			func(r *http.Request) {
				r.URL.Path += "/x"
			},
			404,
			"not_found",
		},
		{
			"method",
			[]int{0, 1, 2},
			func(r *http.Request) {
				r.Method = http.MethodPut
			},
			405,
			"method_not_allowed",
		},
		{
			"query",
			[]int{0, 1, 2},
			func(r *http.Request) {
				r.URL.RawQuery = "a=b"
			},
			400,
			"invalid_request",
		},
		{
			"authorization",
			[]int{0, 1, 2},
			func(r *http.Request) {
				r.Header.Set("Authorization", "Bearer "+strings.Repeat("A", 43))
			},
			400,
			"invalid_request",
		},
		{
			"idempotency on completion",
			[]int{1, 2},
			func(r *http.Request) {
				r.Header.Set("Idempotency-Key", "forbidden")
			},
			400,
			"invalid_request",
		},
		{
			"missing idempotency",
			[]int{0},
			func(r *http.Request) {
				r.Header.Del("Idempotency-Key")
			},
			400,
			"invalid_request",
		},
		{
			"unknown host",
			[]int{0, 1, 2},
			func(r *http.Request) {
				r.Host = "other.example"
			},
			421,
			"misdirected_request",
		},
		{
			"plain http",
			[]int{0, 1, 2},
			func(r *http.Request) {
				r.TLS = nil
			},
			400,
			"invalid_request",
		},
		{
			"missing synchronizer",
			[]int{0, 1, 2},
			func(r *http.Request) {
				r.Header.Del("X-CSRF-Token")
			},
			403,
			"origin_or_csrf_denied",
		},
		{
			"missing session",
			[]int{0, 1, 2},
			func(r *http.Request) {
				cookies := r.Cookies()
				r.Header.Del("Cookie")
				for _, c := range cookies {
					if c.Name != "__Host-identity_session" {
						r.AddCookie(c)
					}
				}
			},
			403,
			"denied",
		},
		{
			"missing device",
			[]int{0},
			func(r *http.Request) {
				r.Header.Del("Cookie")
				r.AddCookie(
					&http.Cookie{
						Name:  "__Host-identity_session",
						Value: strings.Repeat("A", 43),
					},
				)
			},
			400,
			"invalid_request",
		},
		{
			"forged device",
			[]int{0},
			func(r *http.Request) {
				r.Header.Del("Cookie")
				r.AddCookie(
					&http.Cookie{
						Name:  "__Host-identity_device",
						Value: strings.Repeat("A", 43),
					},
				)
				r.AddCookie(
					&http.Cookie{
						Name:  "__Host-identity_session",
						Value: strings.Repeat("A", 43),
					},
				)
			},
			400,
			"invalid_request",
		},
	}
	body := func(text string) func(*http.Request) {
		return func(r *http.Request) {
			r.Body, r.ContentLength = io.NopCloser(
				strings.NewReader(text),
			), int64(len(text))
		}
	}
	for _, text := range []string{
		`[`,
		`{"flowID":"session-a"}`,
		`{"flowID":"session a","sendCommandID":"AQEBAQEBAQEBAQEBAQEBAQ","code":"123456"}`,
	} {
		rows = append(
			rows,
			row{"body " + text, []int{0, 1, 2}, body(text), 400, "invalid_request"},
		)
	}
	rows = append(
		rows,
		row{
			"empty code",
			[]int{1},
			body(
				`{"flowID":"session-a","sendCommandID":"AQEBAQEBAQEBAQEBAQEBAQ","code":""}`,
			),
			400,
			"invalid_request",
		},
		row{
			"malformed recovery",
			[]int{2},
			body(`{"flowID":"session-a","recovery":{}}`),
			400,
			"invalid_request",
		},
	)
	for _, change := range []bool{false, true} {
		for _, row := range rows {
			for _, mode := range row.modes {
				h := newEmailOTPHarness(t)
				status, out, header := h.serve(change, mode, row.edit)
				if status != row.status ||
					out.Error != row.code ||
					out.CommitOutcome != "none" ||
					out.CommandID != "" ||
					h.owner.calls != 0 {
					t.Fatal(
						"malformed email OTP transport was not refused exactly",
						change,
						mode,
						row.name,
						status,
						out,
					)
				}
				if row.status == 405 && header.Get("Allow") != http.MethodPost {
					t.Fatal("method refusal lost Allow", change, mode)
				}
			}
		}
	}
}

func TestEmailOTPRoutesRefuseRecoveryAliasingItsSend(t *testing.T) {
	for _, change := range []bool{false, true} {
		h := newEmailOTPHarness(t)
		b := h.recovery
		b.SendCommandID = b.Attempt.CommandID
		body, _ := json.Marshal(
			map[string]any{"flowID": "session-a", "recovery": wireRecovery(b)},
		)
		h.body[2] = string(body)
		if status, out, _ := h.serve(change, 2, nil); status != 400 || out.Error != "invalid_request" || h.owner.calls != 0 {
			t.Fatal(
				"recovery naming its send as the attempt was admitted",
				change,
				status,
				out,
			)
		}
	}
}

func TestEmailOTPRoutesRefuseForeignOrUnprovenSessions(t *testing.T) {
	type row struct {
		name   string
		setup  func(*emailOTPHarness)
		status int
		code   string
	}
	foreign := func(edit func(*session.SessionSpec)) func(*emailOTPHarness) {
		return func(h *emailOTPHarness) {
			spec := h.spec
			edit(&spec)
			h.session(spec)
		}
	}
	rows := []row{
		{
			"owner denial",
			func(h *emailOTPHarness) {
				h.owner.sessionErr = identity.ForbiddenError{}
			},
			403,
			"denied",
		},
		{
			"owner outage",
			func(h *emailOTPHarness) {
				h.owner.sessionErr = errors.New("outage")
			},
			503,
			"unavailable",
		},
		{
			"zero session",
			func(h *emailOTPHarness) {
				h.owner.record = session.Session{}
			},
			503,
			"unavailable",
		},
		{
			"foreign tenant",
			foreign(
				func(s *session.SessionSpec) {
					lookup, _ := session.NewDigestKey(1, make([]byte, 32))
					token, _ := session.NewToken(32)
					s.TenantID, s.Authentication.Proof.Tenant = "tenant-b", "tenant-b"
					s.Lookup, _ = token.Digest(lookup, "tenant-b")
				},
			),
			503,
			"unavailable",
		},
		{
			"other flow",
			foreign(
				func(s *session.SessionSpec) {
					s.SessionID = "session-b"
				},
			),
			503,
			"unavailable",
		},
		{
			"no synchronizer",
			func(h *emailOTPHarness) {
				record, err := session.NewSession(h.spec)
				if err != nil {
					h.t.Fatal(err)
				}
				h.owner.record = record
			},
			403,
			"denied",
		},
		{
			"wrong synchronizer",
			func(h *emailOTPHarness) {
				csrf := h.csrf
				h.session(h.spec)
				h.csrf = csrf
			},
			403,
			"denied",
		},
	}
	for _, change := range []bool{false, true} {
		for _, row := range rows {
			for mode := range 3 {
				h := newEmailOTPHarness(t)
				row.setup(h)
				status, out, _ := h.serve(change, mode, nil)
				if status != row.status ||
					out.Error != row.code ||
					out.CommitOutcome != "none" ||
					h.owner.calls != 0 {
					t.Fatal(
						"unproven email OTP session was not refused exactly",
						change,
						mode,
						row.name,
						status,
						out,
					)
				}
			}
		}
	}
}

func TestEmailOTPCompletionRefusesForeignChallenge(t *testing.T) {
	rows := []struct {
		name   string
		setup  func(*emailOTPHarness)
		status int
		code   string
	}{
		{
			"owner denial",
			func(h *emailOTPHarness) {
				h.owner.challengeErr = identity.ForbiddenError{}
			},
			403,
			"denied",
		},
		{
			"invalid attempt",
			func(h *emailOTPHarness) {
				h.owner.challengeErr = otp.ErrInvalidAttempt
			},
			400,
			"invalid_request",
		},
		{
			"foreign user",
			func(h *emailOTPHarness) {
				h.owner.challengeUser = "user-b"
			},
			503,
			"unavailable",
		},
		{
			"zero target",
			func(h *emailOTPHarness) {
				h.owner.badTarget = true
			},
			503,
			"unavailable",
		},
	}
	for _, change := range []bool{false, true} {
		for _, row := range rows {
			h := newEmailOTPHarness(t)
			row.setup(h)
			status, out, _ := h.serve(change, 1, nil)
			if status != row.status ||
				out.Error != row.code ||
				out.CommitOutcome != "none" ||
				h.owner.calls != 0 {
				t.Fatal(
					"foreign email OTP challenge was not refused exactly",
					change,
					row.name,
					status,
					out,
				)
			}
		}
	}
}

func TestEmailOTPSendRefusesUnprovenDestination(t *testing.T) {
	rows := []struct {
		name   string
		setup  func(*emailOTPHarness)
		status int
		code   string
	}{
		{
			"owner denial",
			func(h *emailOTPHarness) {
				h.owner.destinationErr = identity.ForbiddenError{}
			},
			403,
			"denied",
		},
		{
			"owner conflict",
			func(h *emailOTPHarness) {
				h.owner.destinationErr = identity.ConflictError{}
			},
			409,
			"conflict",
		},
	}
	for _, change := range []bool{false, true} {
		for _, row := range rows {
			h := newEmailOTPHarness(t)
			row.setup(h)
			status, out, _ := h.serve(change, 0, nil)
			if status != row.status ||
				out.Error != row.code ||
				out.CommitOutcome != "none" ||
				h.owner.calls != 0 {
				t.Fatal(
					"unproven email OTP destination was not refused exactly",
					change,
					row.name,
					status,
					out,
				)
			}
		}
	}
	h := newEmailOTPHarness(t)
	h.owner.destination = otp.DestinationInput{}
	if status, out, _ := h.serve(true, 0, nil); status != 503 || out.Error != "unavailable" || h.owner.calls != 0 {
		t.Fatal("an empty change destination was admitted", status, out)
	}
	for _, change := range []bool{false, true} {
		h := newEmailOTPHarness(t)
		h.body[0] = `{"flowID":"session-a","addressID":"address-a","addressVersion":0}`
		edit := func(r *http.Request) {}
		if change {
			edit = func(r *http.Request) {
				text := `{"flowID":"session-a","addressID":"address-a","originCommandID":"AAAAAAAAAAAAAAAAAAAAAA"}`
				r.Body, r.ContentLength = io.NopCloser(
					strings.NewReader(text),
				), int64(len(text))
			}
		}
		if status, out, _ := h.serve(change, 0, edit); status != 400 || out.Error != "invalid_request" || h.owner.calls != 0 {
			t.Fatal("an invalid native send request was admitted", change, status, out)
		}
	}
}

func TestEmailOTPSendReportsOwnerOutcomes(t *testing.T) {
	command, _ := identity.NewCommandID()
	rows := []struct {
		name    string
		result  otp.SendResult
		err     error
		status  int
		code    string
		outcome string
		retry   string
	}{
		{
			"denied",
			otp.SendResult{},
			identity.ForbiddenError{},
			403,
			"denied",
			"unknown",
			"",
		},
		{
			"unknown",
			otp.SendResult{CommandID: command, Outcome: identity.CommitOutcomeUnknown},
			identity.UnknownCommitError{CommandID: command},
			503,
			"unavailable",
			"unknown",
			"",
		},
		{
			"in progress",
			otp.SendResult{
				CommandID:  command,
				Outcome:    identity.CommitOutcomeInProgress,
				RetryAfter: 1500 * time.Millisecond,
			},
			nil,
			409,
			"in_progress",
			"in_progress",
			"2",
		},
	}
	for _, change := range []bool{false, true} {
		for _, row := range rows {
			h := newEmailOTPHarness(t)
			h.owner.send, h.owner.sendErr = row.result, row.err
			status, out, header := h.serve(change, 0, nil)
			if status != row.status ||
				out.Error != row.code ||
				out.CommitOutcome != row.outcome ||
				out.CommandID != row.result.CommandID ||
				out.Accepted ||
				header.Get("Retry-After") != row.retry {
				t.Fatal(
					"send did not report the owner outcome exactly",
					change,
					row.name,
					status,
					out,
					header.Get("Retry-After"),
				)
			}
		}
	}
}

func TestEmailOTPCompletionRefusesUnprovenResults(t *testing.T) {
	rows := []struct {
		name    string
		edit    func(*emailOTPHarness, bool)
		status  int
		code    string
		outcome string
	}{
		{
			"owner denial",
			func(h *emailOTPHarness, _ bool) {
				h.owner.verify, h.owner.change = otp.EmailVerifyResult{}, otp.EmailChangeResult{}
				h.owner.verifyErr, h.owner.changeErr = identity.ForbiddenError{}, identity.ForbiddenError{}
			},
			403,
			"denied",
			"unknown",
		},
		{
			"owner conflict",
			func(h *emailOTPHarness, _ bool) {
				h.owner.verify.Outcome, h.owner.change.Outcome = identity.CommitOutcomeConflict, identity.CommitOutcomeConflict
				h.owner.verifyErr, h.owner.changeErr = identity.ConflictError{}, identity.ConflictError{}
			},
			409,
			"conflict",
			"conflict",
		},
		{
			"replayed",
			func(h *emailOTPHarness, _ bool) {
				h.owner.verify.Replayed, h.owner.change.Replayed = true, true
			},
			503,
			"unavailable",
			"committed",
		},
		{
			"not committed",
			func(h *emailOTPHarness, _ bool) {
				h.owner.verify.Outcome, h.owner.change.Outcome = identity.CommitOutcomeNotCommitted, identity.CommitOutcomeNotCommitted
			},
			503,
			"unavailable",
			"not_committed",
		},
		{
			"no address",
			func(h *emailOTPHarness, _ bool) {
				h.owner.verify.Address, h.owner.change.Address = identity.IdentifierProjection{}, identity.IdentifierProjection{}
			},
			503,
			"unavailable",
			"committed",
		},
		{
			"unverified address",
			func(h *emailOTPHarness, change bool) {
				h.owner.verify.Address, h.owner.change.Address = h.projection(
					false,
					2,
					2,
					false,
				), h.projection(false, 2, 2, false)
			},
			503,
			"unavailable",
			"committed",
		},
		{
			"other primacy",
			func(h *emailOTPHarness, change bool) {
				h.owner.verify.Address, h.owner.change.Address = h.projection(
					!change,
					2,
					2,
					true,
				), h.projection(!change, 2, 2, true)
			},
			503,
			"unavailable",
			"committed",
		},
		{
			"stale identifier version",
			func(h *emailOTPHarness, change bool) {
				h.owner.verify.Address, h.owner.change.Address = h.projection(
					change,
					1,
					2,
					true,
				), h.projection(change, 1, 2, true)
			},
			503,
			"unavailable",
			"committed",
		},
		{
			"stale verification version",
			func(h *emailOTPHarness, change bool) {
				h.owner.verify.Address, h.owner.change.Address = h.projection(
					change,
					2,
					3,
					true,
				), h.projection(change, 2, 3, true)
			},
			503,
			"unavailable",
			"committed",
		},
		{
			"no recovery",
			func(h *emailOTPHarness, _ bool) {
				h.owner.verify.Recovery, h.owner.change.Recovery = otp.EmailVerifyRecovery{}, otp.EmailChangeRecovery{}
			},
			503,
			"unavailable",
			"committed",
		},
	}
	for _, change := range []bool{false, true} {
		for _, row := range rows {
			h := newEmailOTPHarness(t)
			h.completion(change)
			row.edit(h, change)
			status, out, _ := h.serve(change, 1, nil)
			if status != row.status ||
				out.Error != row.code ||
				out.CommitOutcome != row.outcome ||
				out.AddressID != "" ||
				out.AddressVersion != 0 ||
				out.Accepted ||
				out.Verified != nil && *out.Verified ||
				out.Changed != nil && *out.Changed {
				t.Fatal(
					"unproven email OTP completion was not refused exactly",
					change,
					row.name,
					status,
					out,
				)
			}
		}
	}
}

func TestEmailOTPRecoveryRefusesUnprovenHistory(t *testing.T) {
	other, _ := identity.NewCommandID()
	rows := []struct {
		name string
		edit func(*emailOTPHarness)
	}{
		{
			"owner error",
			func(h *emailOTPHarness) {
				h.owner.verifyErr, h.owner.changeErr = errors.New(
					"outage",
				), errors.New("outage")
			},
		},
		{
			"no recovery",
			func(h *emailOTPHarness) {
				h.owner.verify.Recovery, h.owner.change.Recovery = otp.EmailVerifyRecovery{}, otp.EmailChangeRecovery{}
			},
		},
		{
			"other recovery",
			func(h *emailOTPHarness) {
				b := h.recovery
				b.ExpectedVersion = 2
				h.owner.verify.Recovery, _ = otp.NewEmailVerifyRecovery(b)
				h.owner.change.Recovery, _ = otp.NewEmailChangeRecovery(b)
			},
		},
		{
			"other command",
			func(h *emailOTPHarness) {
				h.owner.verify.CommandID, h.owner.change.CommandID = other, other
			},
		},
		{
			"fresh",
			func(h *emailOTPHarness) {
				h.owner.verify.Replayed, h.owner.change.Replayed = false, false
			},
		},
		{
			"address",
			func(h *emailOTPHarness) {
				h.owner.verify.Address, h.owner.change.Address = h.projection(
					false,
					2,
					2,
					true,
				), h.projection(false, 2, 2, true)
			},
		},
		{
			"unknown",
			func(h *emailOTPHarness) {
				h.owner.verify.Outcome, h.owner.change.Outcome = identity.CommitOutcomeUnknown, identity.CommitOutcomeUnknown
			},
		},
	}
	for _, change := range []bool{false, true} {
		for _, row := range rows {
			h := newEmailOTPHarness(t)
			h.replay(identity.CommitOutcomeCommitted)
			row.edit(h)
			status, out, _ := h.serve(change, 2, nil)
			if status != 503 ||
				out.Error != "unavailable" ||
				out.AddressID != "" ||
				out.Accepted {
				t.Fatal(
					"unproven email OTP recovery was not refused exactly",
					change,
					row.name,
					status,
					out,
				)
			}
		}
	}
}

func TestEmailOTPConstructorsRefuseIncompleteConfiguration(t *testing.T) {
	h := newEmailOTPHarness(t)
	duplicate, _ := session.NewCSRFKey(1, make([]byte, 32))
	verification := []func(
		*otphttp.EmailVerificationConfig,
	){
		func(c *otphttp.EmailVerificationConfig) {
			c.Service = nil
		},
		func(c *otphttp.EmailVerificationConfig) {
			c.Source = nil
		},
		func(c *otphttp.EmailVerificationConfig) {
			c.PolicyRevision = 0
		},
		func(c *otphttp.EmailVerificationConfig) {
			c.Now = nil
		},
		func(c *otphttp.EmailVerificationConfig) {
			c.MaximumDuration = 0
		},
		func(c *otphttp.EmailVerificationConfig) {
			c.MaximumDuration = time.Minute
		},
		func(c *otphttp.EmailVerificationConfig) {
			c.CSRFKeys = nil
		},
		func(c *otphttp.EmailVerificationConfig) {
			c.CSRFKeys = make([]session.CSRFKey, 17)
		},
		func(c *otphttp.EmailVerificationConfig) {
			c.CSRFKeys = []session.CSRFKey{{}}
		},
		func(c *otphttp.EmailVerificationConfig) {
			c.CSRFKeys = append(c.CSRFKeys, duplicate)
		},
		func(c *otphttp.EmailVerificationConfig) {
			c.Cookie = session.CookiePolicy{}
		},
		func(c *otphttp.EmailVerificationConfig) {
			c.Network.TenantHosts = nil
		},
		func(c *otphttp.EmailVerificationConfig) {
			c.Network.Limits = identityhttp.Limits{}
		},
		func(c *otphttp.EmailVerificationConfig) {
			c.Origin = ""
		},
		func(c *otphttp.EmailVerificationConfig) {
			c.Device = session.BrowserDeviceConfig{}
		},
		func(c *otphttp.EmailVerificationConfig) {
			c.DeliveryRate = nil
		},
		func(c *otphttp.EmailVerificationConfig) {
			c.VerificationRate = nil
		},
	}
	for i, edit := range verification {
		for mode, factory := range []func(
			otphttp.EmailVerificationConfig,
		) (
			http.Handler,
			error,
		){
			otphttp.NewEmailVerificationSendHandler,
			otphttp.NewEmailVerifyHandler,
			otphttp.NewEmailVerifyRecoveryHandler,
		} {
			c := h.verification
			edit(&c)
			_, err := factory(c)
			// The send route alone needs the device codec and delivery rate;
			// completion and recovery alone need the verification rate.
			optional := mode == 0 && i == len(verification)-1 ||
				mode != 0 &&
					(i == len(verification)-2 || i == len(verification)-3)
			if optional != (err == nil) {
				t.Fatal(
					"incomplete email verification configuration was not refused exactly",
					i,
					mode,
					err,
				)
			}
		}
		c := h.verification
		edit(&c)
		if _, err := otphttp.NewEmailVerificationFeature(c); err == nil {
			t.Fatal("incomplete email verification feature was selected", i)
		}
	}
	for i, edit := range []func(
		*otphttp.EmailChangeConfig,
	){
		func(c *otphttp.EmailChangeConfig) {
			c.Service = nil
		},
		func(c *otphttp.EmailChangeConfig) {
			c.Source = nil
		},
		func(c *otphttp.EmailChangeConfig) {
			c.RequestRate = nil
		},
	} {
		c := h.change
		edit(&c)
		if _, err := otphttp.NewEmailChangeRequestHandler(c); err == nil {
			t.Fatal("incomplete email change configuration was admitted", i)
		}
		if _, err := otphttp.NewEmailChangeFeature(c); err == nil {
			t.Fatal("incomplete email change feature was selected", i)
		}
	}
	for _, value := range []any{h.verification, h.change} {
		if data, err := json.Marshal(value); err == nil || data != nil {
			t.Fatal("email OTP configuration serialized")
		}
		if text, ok := value.(interface {
			MarshalText() ([]byte, error)
		}); !ok {
			t.Fatal("email OTP configuration lacks MarshalText")
		} else if data, err := text.MarshalText(); !errors.Is(err, otp.ErrSensitiveSerialization) || data != nil {
			t.Fatal("email OTP configuration text-serialized")
		}
	}
}

func TestEmailOTPFeaturesSelectExactOperations(t *testing.T) {
	h := newEmailOTPHarness(t)
	verification, err := otphttp.NewEmailVerificationFeature(h.verification)
	if err != nil {
		t.Fatal(err)
	}
	change, err := otphttp.NewEmailChangeFeature(h.change)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []struct {
		feature identityhttp.Feature
		ids     []string
		prefix  string
	}{
		{
			verification,
			[]string{
				"identity.otp.send",
				"identity.otp.email-verify",
				"identity.otp.email-verify.recover",
			},
			"IdentityEmailOTP",
		},
		{
			change,
			[]string{
				"identity.otp.email-change-request",
				"identity.otp.email-change-confirm",
				"identity.otp.email-change-confirm.recover",
			},
			"IdentityEmailOTPChange",
		},
	} {
		if len(f.feature.Operations()) != 3 {
			t.Fatal(
				"email OTP feature selected the wrong operations",
				len(f.feature.Operations()),
			)
		}
		for _, op := range f.feature.Operations() {
			mode := slices.Index(f.ids, op.Record.OperationID)
			var definition struct {
				OperationID string           `json:"operationId"`
				Security    []map[string]any `json:"security"`
			}
			if mode < 0 ||
				op.Wire == nil ||
				json.Unmarshal(op.Wire.Definition, &definition) != nil ||
				definition.OperationID != f.ids[mode] ||
				len(definition.Security) != 1 {
				t.Fatal(
					"email OTP operation wire changed",
					op.Record.OperationID,
					string(
						op.
							Wire.
							Definition[:min(
							200,
							len(op.Wire.Definition),
						)],
					),
				)
			}
			_, device := definition.Security[0][f.prefix+"Device"]
			_, cookie := definition.Security[0][f.prefix+"Session"]
			if !cookie ||
				device != (mode == 0) ||
				(mode == 0) != (len(op.Wire.SecuritySchemes) == 2) ||
				mode != 0 && op.Wire.SecuritySchemes != nil {
				t.Fatal("email OTP operation security changed", f.ids[mode])
			}
		}
	}
	for _, change := range []bool{false, true} {
		bound, err := h.handler(change, 1).(interface {
			WithOperationMiddleware(
				[]identityhttp.MiddlewareDescriptor,
			) (http.Handler, error)
		}).WithOperationMiddleware(nil)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.owner.sessionErr = identity.ForbiddenError{}
		bound.ServeHTTP(w, h.request(change, 1, h.body[1], nil))
		h.owner.sessionErr = nil
		if w.Code != http.StatusForbidden ||
			!strings.Contains(w.Body.String(), `"commitOutcome":"none"`) {
			t.Fatal(
				"bound email OTP route lost its response custody",
				change,
				w.Code,
				w.Body.String(),
			)
		}
	}
}

func TestEmailOTPCompletionPaysTheIPBudgetFirst(t *testing.T) {
	for _, change := range []bool{false, true} {
		for _, mode := range []int{1, 2} {
			h := newEmailOTPHarness(t)
			_, rateOwner, _ := fixture(t)
			rate, err := identityhttp.NewChallengeVerificationRateLimiter(
				identityhttp.ChallengeVerificationRateConfig{
					Shared:          &limitedCheckRate{&shared{rateOwner.backend}},
					Namespace:       "email-otp-denied",
					Key:             [32]byte{1},
					Now:             h.verification.Now,
					MaximumDuration: h.verification.MaximumDuration,
				},
			)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(
				func() {
					_ = rate.Close()
				},
			)
			h.verification.VerificationRate, h.change.VerificationRate = rate, rate
			h.owner.sessionErr = errors.New("the session read must not run")
			status, out, header := h.serve(change, mode, nil)
			if status != 429 ||
				out.Error != "rate_limited" ||
				out.CommitOutcome != "none" ||
				header.Get("Retry-After") == "" ||
				h.owner.calls != 0 {
				t.Fatal(
					"a refused IP budget did not stop the route first",
					change,
					mode,
					status,
					out,
				)
			}
		}
	}
}

func TestEmailOTPCompletionRefusesAMalformedSendCommand(t *testing.T) {
	for _, change := range []bool{false, true} {
		h := newEmailOTPHarness(t)
		h.body[1] = `{"flowID":"session-a","sendCommandID":"not-a-command","code":"123456"}`
		if status, out, _ := h.serve(change, 1, nil); status != 400 || out.Error != "invalid_request" || h.owner.calls != 0 {
			t.Fatal(
				"a malformed send command reached the challenge owner",
				change,
				status,
				out,
			)
		}
	}
}

func TestEmailOTPMiddlewareRefusesInvalidDescriptors(t *testing.T) {
	h := newEmailOTPHarness(t)
	invalid := []identityhttp.MiddlewareDescriptor{{}}
	if _, err := otphttp.NewEmailVerificationFeatureWithMiddleware(h.verification, invalid); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("an invalid middleware descriptor selected the verification feature", err)
	}
	if _, err := otphttp.NewEmailChangeFeatureWithMiddleware(h.change, invalid); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("an invalid middleware descriptor selected the change feature", err)
	}
	for _, change := range []bool{false, true} {
		bound, err := h.handler(change, 1).(interface {
			WithOperationMiddleware(
				[]identityhttp.MiddlewareDescriptor,
			) (http.Handler, error)
		}).WithOperationMiddleware(invalid)
		if bound != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal(
				"an invalid middleware descriptor bound an email OTP route",
				change,
				err,
			)
		}
	}
}

func TestEmailOTPInformationalStatusDoesNotCommitTheResponse(t *testing.T) {
	h := newEmailOTPHarness(t)
	h.completion(false)
	early := hook(
		identityhttp.MiddlewareBeforeHandler,
		func(w http.ResponseWriter, r *http.Request, next http.Handler) {
			w.Header().Set("Link", "</style.css>; rel=preload")
			w.WriteHeader(http.StatusEarlyHints)
			next.ServeHTTP(w, r)
		},
	)
	bound, err := h.handler(false, 1).(interface {
		WithOperationMiddleware([]identityhttp.MiddlewareDescriptor) (http.Handler, error)
	}).WithOperationMiddleware([]identityhttp.MiddlewareDescriptor{early})
	if err != nil {
		t.Fatal(err)
	}
	w := &informationalRecorder{ResponseRecorder: httptest.NewRecorder()}
	bound.ServeHTTP(w, h.request(false, 1, h.body[1], nil))
	var out emailOTPReply
	if len(w.informational) != 1 ||
		w.informational[0] != http.StatusEarlyHints ||
		w.Code != 200 ||
		json.Unmarshal(w.Body.Bytes(), &out) != nil ||
		out.Verified == nil ||
		!*out.Verified ||
		out.AddressID != "address-a" ||
		out.CommitOutcome != "committed" ||
		h.owner.calls != 1 {
		t.Fatal(
			"an informational status committed or replaced the verified response",
			w.Code,
			w.Body.String(),
		)
	}
}

// informationalRecorder keeps net/http semantics for 1xx statuses: they are
// sent ahead and never become the final status.
type informationalRecorder struct {
	*httptest.ResponseRecorder
	informational []int
}

func (w *informationalRecorder) WriteHeader(status int) {
	if status < 200 {
		w.informational = append(w.informational, status)
		return
	}
	w.ResponseRecorder.WriteHeader(status)
}

func TestEmailOTPRoutesNameOnlyValidatedCommands(t *testing.T) {
	malformed := identity.CommandID("not-a-command")
	for _, change := range []bool{false, true} {
		h := newEmailOTPHarness(t)
		h.owner.send = otp.SendResult{CommandID: malformed, Outcome: identity.CommitOutcomeCommitted}
		status, out, _ := h.serve(change, 0, nil)
		if status != http.StatusServiceUnavailable || out.Error != "unavailable" || out.CommitOutcome != "unknown" || out.CommandID != "" || out.Accepted || h.owner.calls != 1 {
			t.Fatal("send echoed a malformed owner command", change, status, out)
		}
		h = newEmailOTPHarness(t)
		h.completion(change)
		h.owner.verify.CommandID, h.owner.change.CommandID = malformed, malformed
		status, out, _ = h.serve(change, 1, nil)
		if status != http.StatusServiceUnavailable || out.Error != "unavailable" || out.CommitOutcome != "unknown" || out.CommandID != "" || out.Recovery != nil || out.AddressID != "" {
			t.Fatal("completion echoed a malformed owner command", change, status, out)
		}
	}
}

func TestEmailOTPCompletionProjectsOnlyItsOwnRecovery(t *testing.T) {
	other, _ := identity.NewCommandID()
	rows := []struct {
		name string
		edit func(*otp.CheckRecoveryBindings)
	}{
		{"other attempt", func(b *otp.CheckRecoveryBindings) { b.Attempt.CommandID = other }},
		{"other send", func(b *otp.CheckRecoveryBindings) { b.SendCommandID = other }},
		{"other tenant", func(b *otp.CheckRecoveryBindings) { b.Attempt.TenantID = "tenant-b" }},
	}
	for _, change := range []bool{false, true} {
		for _, row := range rows {
			h := newEmailOTPHarness(t)
			h.completion(change)
			b, _ := h.owner.verify.Recovery.Bindings()
			row.edit(&b)
			h.owner.verify.Recovery, _ = otp.NewEmailVerifyRecovery(b)
			h.owner.change.Recovery, _ = otp.NewEmailChangeRecovery(b)
			status, out, _ := h.serve(change, 1, nil)
			if status != http.StatusServiceUnavailable || out.Error != "unavailable" || out.CommitOutcome != "committed" || out.CommandID != h.owner.verify.CommandID || out.Recovery != nil || out.AddressID != "" {
				t.Fatal("completion projected a recovery of another attempt", change, row.name, status, out)
			}
		}
	}
}

func TestEmailOTPRecoveryNamesOnlyTheOriginal(t *testing.T) {
	foreign, _ := identity.NewCommandID()
	for _, change := range []bool{false, true} {
		h := newEmailOTPHarness(t)
		b := h.recovery
		b.Attempt.CommandID, b.ExpectedVersion = foreign, 2
		h.owner.verify = otp.EmailVerifyResult{CommandID: foreign, Outcome: identity.CommitOutcomeCommitted, Replayed: true}
		h.owner.verify.Recovery, _ = otp.NewEmailVerifyRecovery(b)
		h.owner.change = otp.EmailChangeResult{CommandID: foreign, Outcome: identity.CommitOutcomeCommitted, Replayed: true}
		h.owner.change.Recovery, _ = otp.NewEmailChangeRecovery(b)
		status, out, _ := h.serve(change, 2, nil)
		if status != http.StatusServiceUnavailable || out.Error != "unavailable" || out.CommitOutcome != "unknown" || out.CommandID != h.recovery.Attempt.CommandID || out.Recovery == nil || *out.Recovery != wireRecovery(h.recovery) {
			t.Fatal("recovery named the owner's command or correlation", change, status, out)
		}
	}
}

func TestEmailOTPSendRefusesACommitWithoutACommand(t *testing.T) {
	for _, change := range []bool{false, true} {
		h := newEmailOTPHarness(t)
		h.owner.send = otp.SendResult{Outcome: identity.CommitOutcomeCommitted}
		status, out, _ := h.serve(change, 0, nil)
		if status != http.StatusServiceUnavailable || out.Error != "unavailable" || out.CommitOutcome != "unknown" || out.CommandID != "" || out.Accepted || h.owner.calls != 1 {
			t.Fatal("a committed send without a command was accepted", change, status, out)
		}
	}
}
