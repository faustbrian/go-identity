package sessionhttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
)

const deletionTestToken = "synthetic-confirmation-bearer"

// deletionProofBody is the proof object POST /v1/password/verify returns for
// the fixture's signed record.
const deletionProofBody = `{"proof":{"proofID":"AgICAgICAgICAgICAgICAg","purpose":"identity.password.verify","action":"identity.deletion.request","audience":"identity","issuedAt":"2026-12-23T12:00:00Z","expiresAt":"2026-12-23T12:05:00Z"}}`

type deletionProofs struct {
	record auth.SignedReauthenticationRecord
	err    error
	reads  int
}

func (p *deletionProofs) Reauthentication(_ context.Context, id auth.ProofID) (auth.SignedReauthenticationRecord, error) {
	p.reads++
	if p.err != nil {
		return auth.SignedReauthenticationRecord{}, p.err
	}
	if id != p.record.Proof.Proof.ID {
		return auth.SignedReauthenticationRecord{}, auth.ErrInvalidProof
	}
	return p.record, nil
}

type deletionFixture struct {
	base           *privacyCancelFixture
	config         sessionhttp.DeletionConfig
	request        sessionhttp.DeletionRequestOutcome
	confirm        sessionhttp.DeletionConfirmOutcome
	requestErr     error
	confirmErr     error
	requests       int
	confirms       int
	confirmed      sessionhttp.DeletionConfirmInput
	proofs         *deletionProofs
	skipAdmission  bool
	requestInput   sessionhttp.DeletionRequestInput
	confirmCommand identity.CommandID
}

func newDeletionFixture(t *testing.T) *deletionFixture {
	t.Helper()
	base := newPrivacyCancelFixture(t)
	command, _ := identity.NewCommandID()
	confirmCommand, _ := identity.NewCommandID()
	cascade, _ := identity.NewCascadeID()
	issued := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	proofs := &deletionProofs{record: auth.SignedReauthenticationRecord{Proof: auth.ReauthenticationProof{
		Proof:     auth.Proof{ID: "AgICAgICAgICAgICAgICAg", Tenant: "tenant-a", Subject: "user-a", Method: "password", Assurance: auth.AssuranceSingleFactor, Purpose: "identity.password.verify", Audience: "identity", IssuedAt: issued, ExpiresAt: issued.Add(5 * time.Minute)},
		SessionID: "session-a", SessionVersion: 1, Action: "identity.deletion.request"}}}
	f := &deletionFixture{base: base, confirmCommand: confirmCommand, proofs: proofs,
		request: sessionhttp.DeletionRequestOutcome{CommandID: command, ConfirmationToken: deletionTestToken, ExpiresAt: time.Date(2026, 12, 23, 12, 5, 0, 0, time.UTC)},
		confirm: sessionhttp.DeletionConfirmOutcome{CommandID: confirmCommand, CascadeID: cascade, Generation: 1}}
	f.config = sessionhttp.DeletionConfig{
		Network: base.config.Network, Origin: base.config.Origin, Cookie: base.config.Cookie, Rate: base.config.Rate, Proofs: proofs, MaximumDuration: time.Second,
		Request: func(ctx context.Context, in sessionhttp.DeletionRequestInput, admit sessionhttp.DeletionAdmit) (sessionhttp.DeletionRequestOutcome, error) {
			f.requests++
			f.requestInput = in
			if !f.skipAdmission {
				if err := admit(ctx, "tenant-a", "user-a"); err != nil {
					return sessionhttp.DeletionRequestOutcome{}, err
				}
			}
			return f.request, f.requestErr
		},
		Confirm: func(ctx context.Context, in sessionhttp.DeletionConfirmInput, admit sessionhttp.DeletionConfirmAdmit) (sessionhttp.DeletionConfirmOutcome, error) {
			f.confirms++
			f.confirmed = in
			if !f.skipAdmission {
				if err := admit(ctx, "tenant-a", "user-a", f.confirmCommand); err != nil {
					return sessionhttp.DeletionConfirmOutcome{}, err
				}
			}
			return f.confirm, f.confirmErr
		},
	}
	return f
}

func deletionHTTP(t *testing.T, f *deletionFixture) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	ops, err := sessionhttp.NewDeletionOperations(f.config)
	if err != nil {
		t.Fatal("construct deletion operations", err)
	}
	h, doc, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: f.config.Network, HandlerTimeout: time.Second,
		Document: identityhttp.DocumentConfig{Title: "Deletion", Version: "1"}}, ops, nil)
	if err != nil {
		t.Fatal("select deletion in real router", err)
	}
	return h, doc
}

func deletionRequestMessage(f *deletionFixture, body string) *http.Request {
	r := privacyCancelRequest(f.base, body)
	r.URL.Path = "/v1/deletion/request"
	r.RequestURI = r.URL.RequestURI()
	r.Header.Set("Idempotency-Key", "Deletion-Key.1")
	return r
}

func deletionConfirmMessage(f *deletionFixture, body string) *http.Request {
	r := privacyCancelRequest(f.base, body)
	r.URL.Path = "/v1/deletion/confirm"
	r.RequestURI = r.URL.RequestURI()
	return r
}

func serveDeletion(t *testing.T, h http.Handler, r *http.Request, secrets ...string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("deletion response allowed caching")
	}
	for _, secret := range secrets {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatal("deletion response disclosed a credential")
		}
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal("deletion response is not JSON", w.Code, w.Body.String())
	}
	return w, body
}

func TestDeletionRequestReleasesTheConfirmationOnceForTheSignedProof(t *testing.T) {
	f := newDeletionFixture(t)
	h, _ := deletionHTTP(t, f)
	w, body := serveDeletion(t, h, deletionRequestMessage(f, deletionProofBody), f.base.wire, f.base.csrfWire, "Deletion-Key.1")
	if w.Code != 200 || body["confirmationToken"] != deletionTestToken || body["commitOutcome"] != "committed" || body["expiresAt"] != "2026-12-23T12:05:00Z" || len(w.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("deletion request", w.Code, body)
	}
	if f.requests != 1 || f.requestInput.Proof != f.proofs.record.Proof {
		t.Fatal("owner did not receive the original signed proof")
	}
	// A same-key replay carries no confirmation.
	f.request.ConfirmationToken = ""
	if w, body := serveDeletion(t, h, deletionRequestMessage(f, deletionProofBody), deletionTestToken); w.Code != 200 || body["confirmationToken"] != nil {
		t.Fatal("replay released a confirmation", w.Code, body)
	}
}

func TestDeletionConfirmClearsTheSessionCookieOnCommit(t *testing.T) {
	f := newDeletionFixture(t)
	h, _ := deletionHTTP(t, f)
	for range 2 {
		w, body := serveDeletion(t, h, deletionConfirmMessage(f, `{"confirmationToken":"`+deletionTestToken+`"}`), deletionTestToken, f.base.wire, f.base.csrfWire)
		if w.Code != 200 || body["status"] != "deletion-pending" || body["generation"] != float64(1) {
			t.Fatal("deletion confirm", w.Code, body)
		}
		cookies := w.Header().Values("Set-Cookie")
		if len(cookies) != 1 || !strings.Contains(cookies[0], "Max-Age=0") {
			t.Fatal("confirmation did not clear the session cookie", cookies)
		}
	}
	if f.confirmed.ConfirmationToken != deletionTestToken {
		t.Fatal("owner did not receive the confirmation token")
	}
	// A refusal keeps the cookie.
	f.confirmErr = identity.ForbiddenError{}
	if w, _ := serveDeletion(t, h, deletionConfirmMessage(f, `{"confirmationToken":"`+deletionTestToken+`"}`)); w.Code != http.StatusForbidden || len(w.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("refused confirmation cleared the cookie", w.Code)
	}
}

// A 401 on confirm clears the cookie too: the session is dead either way.
func TestDeletionConfirmClearsTheSessionCookieOn401(t *testing.T) {
	for name, c := range map[string]struct {
		err    error
		mutate func(*http.Request)
	}{
		"owner session":       {session.ErrUnauthenticated, nil},
		"owner identity":      {identity.UnauthenticatedError{}, nil},
		"transport no cookie": {nil, func(r *http.Request) { r.Header.Del("Cookie") }},
	} {
		t.Run(name, func(t *testing.T) {
			f := newDeletionFixture(t)
			f.confirmErr = c.err
			h, _ := deletionHTTP(t, f)
			r := deletionConfirmMessage(f, `{"confirmationToken":"`+deletionTestToken+`"}`)
			if c.mutate != nil {
				c.mutate(r)
			}
			w, _ := serveDeletion(t, h, r)
			cookies := w.Header().Values("Set-Cookie")
			if w.Code != http.StatusUnauthorized || len(cookies) != 1 || !strings.Contains(cookies[0], "Max-Age=0") {
				t.Fatal("401 kept the session cookie", w.Code, cookies)
			}
		})
	}
	// The request route never clears the cookie.
	f := newDeletionFixture(t)
	f.requestErr = session.ErrUnauthenticated
	h, _ := deletionHTTP(t, f)
	if w, _ := serveDeletion(t, h, deletionRequestMessage(f, deletionProofBody)); w.Code != http.StatusUnauthorized || len(w.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("request 401 cleared the cookie", w.Code)
	}
}

// Only the original signed record matching the caller's projection reaches
// the owner; the caller's copy grants nothing.
func TestDeletionRequestRequiresTheMatchingSignedProof(t *testing.T) {
	for name, c := range map[string]struct {
		mutate func(*auth.SignedReauthenticationRecord)
		body   string
		err    error
		status int
	}{
		"unknown proof":   {nil, strings.Replace(deletionProofBody, "AgICAgICAgICAgICAgICAg", "AwMDAwMDAwMDAwMDAwMDAw", 1), nil, 403},
		"other tenant":    {func(r *auth.SignedReauthenticationRecord) { r.Proof.Proof.Tenant = "tenant-b" }, deletionProofBody, nil, 403},
		"other action":    {func(r *auth.SignedReauthenticationRecord) { r.Proof.Action = "identity.mfa.disable" }, deletionProofBody, nil, 403},
		"other purpose":   {func(r *auth.SignedReauthenticationRecord) { r.Proof.Proof.Purpose = "identity.user.anonymize" }, deletionProofBody, nil, 403},
		"other audience":  {nil, strings.Replace(deletionProofBody, `"audience":"identity"`, `"audience":"other"`, 1), nil, 403},
		"moved expiry":    {nil, strings.Replace(deletionProofBody, "12:05:00Z", "12:06:00Z", 1), nil, 403},
		"moved issue":     {nil, strings.Replace(deletionProofBody, "12:00:00Z", "11:59:00Z", 1), nil, 403},
		"claimed action":  {nil, strings.Replace(deletionProofBody, "identity.deletion.request", "identity.mfa.disable", 1), nil, 403},
		"source outage":   {nil, deletionProofBody, errors.New("proof store down"), 503},
		"source rejected": {nil, deletionProofBody, auth.ErrInvalidProof, 403},
	} {
		t.Run(name, func(t *testing.T) {
			f := newDeletionFixture(t)
			if c.mutate != nil {
				c.mutate(&f.proofs.record)
			}
			f.proofs.err = c.err
			h, _ := deletionHTTP(t, f)
			w, body := serveDeletion(t, h, deletionRequestMessage(f, c.body))
			if w.Code != c.status || f.requests != 0 || f.proofs.reads != 1 {
				t.Fatal("proof not matched before the owner", w.Code, f.requests, f.proofs.reads)
			}
			// A proof refusal answers exactly as the owner's refusal does.
			if c.status == http.StatusForbidden {
				f.proofs.err, f.requestErr = nil, identity.ForbiddenError{}
				f.proofs.record = newDeletionFixture(t).proofs.record
				owner, ownerBody := serveDeletion(t, h, deletionRequestMessage(f, deletionProofBody))
				if owner.Code != w.Code || ownerBody["error"] != body["error"] || body["error"] != "forbidden" || owner.Body.String() != w.Body.String() {
					t.Fatal("proof refusal is distinguishable from the owner's", w.Body.String(), owner.Body.String())
				}
			}
		})
	}
}

func TestDeletionMapsOwnerFailures(t *testing.T) {
	for name, c := range map[string]struct {
		err    error
		status int
		key    string
		want   string
	}{
		"forbidden":   {identity.ForbiddenError{}, 403, "error", "forbidden"},
		"conflict":    {identity.ConflictError{}, 409, "error", "conflict"},
		"sole owner":  {identity.SoleOrganizationOwnerError{}, 409, "error", "sole_owner"},
		"unbounded":   {identity.OrganizationOwnershipUnboundedError{}, 409, "error", "ownership_unbounded"},
		"unavailable": {identity.UnavailableError{}, 503, "error", "unavailable"},
		"cancelled":   {identity.CancelledError{}, 503, "error", "unavailable"},
		"unknown":     {identity.UnknownCommitError{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ"}, 202, "commandID", "AQEBAQEBAQEBAQEBAQEBAQ"},
		"foreign":     {errors.New("outside the closed set"), 202, "commitOutcome", "unknown"},
	} {
		for _, route := range []string{"request", "confirm"} {
			t.Run(name+"/"+route, func(t *testing.T) {
				f := newDeletionFixture(t)
				f.requestErr, f.confirmErr = c.err, c.err
				h, _ := deletionHTTP(t, f)
				r := deletionRequestMessage(f, deletionProofBody)
				if route == "confirm" {
					r = deletionConfirmMessage(f, `{"confirmationToken":"`+deletionTestToken+`"}`)
				}
				if w, body := serveDeletion(t, h, r); w.Code != c.status || body[c.key] != c.want || len(w.Header().Values("Set-Cookie")) != 0 {
					t.Fatal("owner failure", w.Code, body)
				}
			})
		}
	}
}

func TestDeletionRefusesBadTransportBeforeTheOwner(t *testing.T) {
	for name, c := range map[string]struct {
		confirm bool
		body    string
		mutate  func(*http.Request)
		status  int
	}{
		"request no key":       {false, deletionProofBody, func(r *http.Request) { r.Header.Del("Idempotency-Key") }, 400},
		"request extra field":  {false, strings.Replace(deletionProofBody, `{"proof"`, `{"versions":1,"proof"`, 1), nil, 400},
		"request extra proof":  {false, strings.Replace(deletionProofBody, `{"proofID"`, `{"subject":"user-b","proofID"`, 1), nil, 400},
		"request short proof":  {false, strings.Replace(deletionProofBody, `"audience":"identity",`, ``, 1), nil, 400},
		"request password":     {false, `{"password":"p"}`, nil, 400},
		"request proof string": {false, `{"proof":"AgICAgICAgICAgICAgICAg"}`, nil, 400},
		"request no csrf":      {false, deletionProofBody, func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, 403},
		"request bearer":       {false, deletionProofBody, func(r *http.Request) { r.Header.Set("Authorization", "Bearer x") }, 400},
		"request query":        {false, deletionProofBody, func(r *http.Request) { r.URL.RawQuery = "x=1" }, 400},
		"confirm with key":     {true, `{"confirmationToken":"t"}`, func(r *http.Request) { r.Header.Set("Idempotency-Key", "k") }, 400},
		"confirm no token":     {true, `{}`, nil, 400},
		"confirm long token":   {true, `{"confirmationToken":"` + strings.Repeat("a", 4097) + `"}`, nil, 400},
		"confirm other origin": {true, `{"confirmationToken":"t"}`, func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }, 403},
		"confirm no cookie":    {true, `{"confirmationToken":"t"}`, func(r *http.Request) { r.Header.Del("Cookie") }, 401},
		"confirm get":          {true, `{"confirmationToken":"t"}`, func(r *http.Request) { r.Method = http.MethodGet }, 405},
	} {
		t.Run(name, func(t *testing.T) {
			f := newDeletionFixture(t)
			h, _ := deletionHTTP(t, f)
			r := deletionRequestMessage(f, c.body)
			if c.confirm {
				r = deletionConfirmMessage(f, c.body)
			}
			if c.mutate != nil {
				c.mutate(r)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != c.status || f.requests != 0 || f.confirms != 0 || f.proofs.reads != 0 {
				t.Fatal("bad transport", w.Code, w.Body.String(), f.requests, f.confirms)
			}
		})
	}
}

func TestDeletionOwnerMustAdmitOnce(t *testing.T) {
	f := newDeletionFixture(t)
	f.skipAdmission = true
	h, _ := deletionHTTP(t, f)
	if w, body := serveDeletion(t, h, deletionRequestMessage(f, deletionProofBody)); w.Code != http.StatusAccepted || body["commitOutcome"] != "unknown" {
		t.Fatal("request without rate admission", w.Code, body)
	}
	if w, _ := serveDeletion(t, h, deletionConfirmMessage(f, `{"confirmationToken":"t"}`)); w.Code != http.StatusAccepted || len(w.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("confirm without rate admission", w.Code)
	}
}

func TestDeletionWireValidatesActualResponses(t *testing.T) {
	f := newDeletionFixture(t)
	h, doc := deletionHTTP(t, f)
	parsed, err := openapi.ParseJSON(t.Context(), bytes.NewReader(doc.JSON()), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		path string
		r    func() *http.Request
		err  error
	}{
		{"/v1/deletion/request", func() *http.Request { return deletionRequestMessage(f, deletionProofBody) }, nil},
		{"/v1/deletion/request", func() *http.Request { return deletionRequestMessage(f, deletionProofBody) }, identity.ConflictError{}},
		{"/v1/deletion/confirm", func() *http.Request { return deletionConfirmMessage(f, `{"confirmationToken":"t"}`) }, nil},
		{"/v1/deletion/confirm", func() *http.Request { return deletionConfirmMessage(f, `{"confirmationToken":"t"}`) }, identity.UnknownCommitError{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ"}},
	} {
		f.requestErr, f.confirmErr = c.err, c.err
		w := httptest.NewRecorder()
		h.ServeHTTP(w, c.r())
		node := parsed.Raw()
		for _, key := range []string{"paths", c.path, "post", "responses", strconv.Itoa(w.Code), "content", "application/json", "schema"} {
			var ok bool
			if node, ok = node.Lookup(key); !ok {
				t.Fatal("wire omitted an actual response schema", c.path, w.Code)
			}
		}
		instance, err := parse.JSON(t.Context(), bytes.NewReader(w.Body.Bytes()), parse.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		if report, err := validate.SchemaInstance(t.Context(), parsed, node, instance, validate.InstanceOptions{Direction: validate.DirectionResponse}); err != nil || !report.Valid() {
			t.Fatal("OpenAPI rejected an actual deletion response", c.path, w.Code, w.Body.String(), err)
		}
	}
}
