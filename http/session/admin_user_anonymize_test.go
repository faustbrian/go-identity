package sessionhttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
)

const anonymizeBody = `{"userID":"target-user","reason":"retention-expired"}`

type anonymizeNative struct {
	input             sessionhttp.AdminUserAnonymizeInput
	passwordLength    int
	calls, admissions int
	actor             identity.UserID
	err               error
	change            func(*identity.CommandResult)
}

func (n *anonymizeNative) AnonymizeUserWithAdmission(ctx context.Context, input sessionhttp.AdminUserAnonymizeInput, admit func(context.Context, identity.UserID) error) (identity.CommandResult, error) {
	n.calls++
	n.input = input
	n.passwordLength = input.Password.Len()
	for range n.admissions {
		if err := admit(ctx, n.actor); err != nil {
			return identity.CommandResult{}, err
		}
	}
	result := identity.CommandResult{
		Binding: identity.CommandBinding{CommandID: adminStatusCommand, TenantID: input.TenantID, UserID: input.UserID,
			ActorID: identity.ActorID(n.actor), ActorKind: authorization.SubjectUser, OperationID: identity.UserAnonymizeOperation,
			SchemaID: identity.UserAnonymizeSchema, SchemaVersion: 1, PolicyID: "privacy", PolicyVersion: 3, CorrelationID: "private-case"},
		Outcome: identity.CommitOutcomeCommitted, AuditEventID: "private-audit",
		UserAnonymize: &identity.UserAnonymizeReceipt{
			PreviousUserVersion: 9007199254740992, UserVersion: 9007199254740993,
			PreviousAuthorityVersion: 3, AuthorityVersion: 4, PreviousPrivacyEpoch: 5, PrivacyEpoch: 6,
			LegalHold: true, LegalHoldVersion: 7, RetentionPolicyVersion: ^uint64(0), ConsumerManifestSHA256: [32]byte{1},
			CascadeID: adminStatusCommand, Generation: 1, Status: identity.RevocationPending, ManifestVersion: identity.UserAnonymizeManifestVersion,
		},
	}
	if n.change != nil {
		n.change(&result)
	}
	return result, n.err
}

type anonymizeRate struct {
	configured bool
	calls      int
	facts      identityhttp.NetworkFacts
	actor      identity.UserID
	retry      time.Duration
	err        error
}

func (r *anonymizeRate) Configured() bool { return r != nil && r.configured }
func (r *anonymizeRate) AdmitUserAnonymize(_ context.Context, facts identityhttp.NetworkFacts, actor identity.UserID) (time.Duration, error) {
	r.calls++
	r.facts, r.actor = facts, actor
	return r.retry, r.err
}

func anonymizeFixture(t *testing.T) (*anonymizeNative, *anonymizeRate, sessionhttp.AdminUserAnonymizeConfig) {
	t.Helper()
	_, _, base := adminStatusFixture(t)
	n := &anonymizeNative{admissions: 1, actor: "authenticated-admin"}
	r := &anonymizeRate{configured: true}
	return n, r, sessionhttp.AdminUserAnonymizeConfig{Network: base.Network, TrustedOrigins: base.TrustedOrigins,
		OriginalCookieName: base.OriginalCookieName, MaximumDuration: time.Second, Native: n, Rate: r,
		Device: browserDeviceHTTPConfig(t), Now: func() time.Time { return time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC) }}
}

func anonymizeDevice(t *testing.T, c sessionhttp.AdminUserAnonymizeConfig) (*http.Cookie, string) {
	t.Helper()
	codec, err := session.NewBrowserDeviceCodec(c.Device)
	if err != nil {
		t.Fatal(err)
	}
	device, err := codec.Issue(t.Context(), c.Now(), "tenant-a", "https://tenant.example")
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := http.ParseSetCookie(device.CookieHeader())
	if err != nil {
		t.Fatal(err)
	}
	return cookie, device.DeviceID()
}

func anonymizeHandler(t *testing.T, c sessionhttp.AdminUserAnonymizeConfig) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	f, err := sessionhttp.NewAdminUserAnonymizeFeature(c)
	if err != nil {
		t.Fatal("construct administrator anonymization feature", err)
	}
	h, doc, err := identityhttp.NewDocumentedHandler(context.Background(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{f}})
	if err != nil {
		t.Fatal("construct documented administrator anonymization handler", err)
	}
	return h, doc
}

func anonymizeRequest(body string) *http.Request {
	r := adminStatusRequest(true, body)
	r.URL.Path = "/v1/user/anonymize"
	r.RequestURI = r.URL.RequestURI()
	return r
}

func TestAdminUserAnonymizeCommittedPendingProjectionAndPasswordLifetime(t *testing.T) {
	for _, withPassword := range []bool{false, true} {
		t.Run(fmt.Sprint(withPassword), func(t *testing.T) {
			n, rate, c := anonymizeFixture(t)
			h, doc := anonymizeHandler(t, c)
			body := anonymizeBody
			var deviceCookie *http.Cookie
			var deviceID string
			if withPassword {
				body = `{"userID":"target-user","reason":"retention-expired","password":"SYNTHETIC-CANDIDATE"}`
				deviceCookie, deviceID = anonymizeDevice(t, c)
			}
			r := anonymizeRequest(body)
			if deviceCookie != nil {
				r.AddCookie(deviceCookie)
			}
			w := serveAdminStatus(t, h, r)
			if w.Code != 200 || n.calls != 1 || rate.calls != 1 {
				t.Fatalf("status=%d native=%d rate=%d body=%s", w.Code, n.calls, rate.calls, w.Body.String())
			}
			csrf, _ := n.input.CSRF.Reveal()
			key, _ := identity.NewIdempotencyKey([]byte(adminStatusKey))
			gotDigest, err := n.input.IdempotencyKey.Digest([32]byte{1})
			wantDigest, _ := key.Digest([32]byte{1})
			if err != nil || gotDigest != wantDigest || csrf != adminStatusToken(2) || n.input.Bearer.Token() != adminStatusToken(3) || n.input.TenantID != "tenant-a" || n.input.UserID != "target-user" || n.input.Reason != "retention-expired" || n.input.Network != "198.51.100.7" {
				t.Fatal("native request lost canonical scope or original custody")
			}
			if rate.actor != n.actor || !rate.facts.Valid() || rate.facts.TenantID() != "tenant-a" {
				t.Fatal("quota lost native authenticated actor or mapped network")
			}
			if n.input.Device != deviceID {
				t.Fatal("native request lost original signed device correlation")
			}
			if deviceCookie != nil && (n.input.Device == deviceCookie.Value || strings.Contains(w.Body.String(), deviceCookie.Value) || strings.Contains(w.Body.String(), deviceID)) {
				t.Fatal("device custody was not resolved or leaked into the response")
			}
			if withPassword && n.passwordLength != len("SYNTHETIC-CANDIDATE") || !withPassword && n.passwordLength != 0 || n.input.Password.Len() != 0 {
				t.Fatal("password was not borrowed only for the synchronous native call")
			}
			var out map[string]any
			if json.Unmarshal(w.Body.Bytes(), &out) != nil || len(out) != 9 || out["commandID"] != adminStatusCommand || out["commitOutcome"] != "committed" || out["status"] != "pending" || out["cascadeID"] != adminStatusCommand || out["generation"] != "1" || out["userVersion"] != "9007199254740993" || out["legalHold"] != true || out["legalHoldVersion"] != "7" || out["retentionPolicyVersion"] != "18446744073709551615" {
				t.Fatal("committed output is not the exact safe decimal-string pending projection", w.Body.String())
			}
			for _, secret := range []string{"private-case", "private-audit", "retention-expired", "SYNTHETIC-CANDIDATE", "target-user", "authenticated-admin"} {
				if strings.Contains(w.Body.String(), secret) {
					t.Fatal("response disclosed private native fields")
				}
			}
			ops := doc.Operations()
			if len(ops) != 1 || ops[0].Record.OperationID != identity.UserAnonymizeOperation || ops[0].Record.Owners[0] != "identity" || ops[0].Record.RatePolicy != "rate.admin" || ops[0].Record.Idempotency != "keyed" {
				t.Fatal("canonical route policy changed")
			}
			var document map[string]any
			if json.Unmarshal(doc.JSON(), &document) != nil {
				t.Fatal("invalid OpenAPI document")
			}
			wire := document["paths"].(map[string]any)["/v1/user/anonymize"].(map[string]any)["post"].(map[string]any)
			deviceParameter := false
			for _, parameter := range wire["parameters"].([]any) {
				p := parameter.(map[string]any)
				if p["name"] == "__Host-identity_device" && p["in"] == "cookie" && p["required"] == false {
					if p["schema"] != nil {
						t.Fatal("device cookie uses nonportable direct parameter schema")
					}
					schema := p["content"].(map[string]any)["text/plain"].(map[string]any)["schema"].(map[string]any)
					if schema["minLength"] != float64(114) || schema["maxLength"] != float64(114) {
						t.Fatal("device cookie lost exact wire length")
					}
					deviceParameter = true
				}
			}
			if !deviceParameter {
				t.Fatal("wire omits conditionally required browser-device cookie")
			}
			request := wire["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
			requestProperties := request["properties"].(map[string]any)
			if request["additionalProperties"] != false || len(requestProperties) != 3 || len(request["required"].([]any)) != 2 || requestProperties["password"].(map[string]any)["writeOnly"] != true {
				t.Fatal("wire request changed native-owned optional password contract")
			}
			success := wire["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
			properties := success["properties"].(map[string]any)
			if success["additionalProperties"] != false || len(properties) != len(out) || len(success["required"].([]any)) != len(out) {
				t.Fatal("wire success schema differs from emitted fields")
			}
			for key := range out {
				if properties[key] == nil {
					t.Fatal("emitted property missing from wire schema", key)
				}
			}
			for _, key := range []string{"generation", "userVersion", "legalHoldVersion", "retentionPolicyVersion"} {
				if properties[key].(map[string]any)["type"] != "string" {
					t.Fatal("uint64 wire field is not a decimal string", key)
				}
			}
		})
	}
}

func TestAdminUserAnonymizePasswordRequiresOriginalBrowserDevice(t *testing.T) {
	n, rate, c := anonymizeFixture(t)
	h, _ := anonymizeHandler(t, c)
	w := serveAdminStatus(t, h, anonymizeRequest(`{"userID":"target-user","reason":"retention-expired","password":"SYNTHETIC-CANDIDATE"}`))
	if w.Code != 400 || n.calls != 0 || rate.calls != 0 {
		t.Fatal("password verification admitted without original browser-device custody")
	}
	// An equal committed retry carries no password or device credential.
	w = serveAdminStatus(t, h, anonymizeRequest(anonymizeBody))
	if w.Code != 200 || n.calls != 1 || rate.calls != 1 || n.input.Device != "" {
		t.Fatal("passwordless keyed retry acquired a device requirement")
	}
}

func TestAdminUserAnonymizeWireIncludesExactSharedRouterErrors(t *testing.T) {
	_, _, c := anonymizeFixture(t)
	_, doc := anonymizeHandler(t, c)
	var document map[string]any
	if json.Unmarshal(doc.JSON(), &document) != nil {
		t.Fatal("invalid OpenAPI document")
	}
	wire := document["paths"].(map[string]any)["/v1/user/anonymize"].(map[string]any)["post"].(map[string]any)
	responses := wire["responses"].(map[string]any)
	for status, code := range map[string]string{
		"400": "invalid_request", "403": "https_required", "404": "not_found", "405": "method_not_allowed", "421": "misdirected_request", "503": "unavailable",
	} {
		schema := responses[status].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
		variants, ok := schema["oneOf"].([]any)
		if !ok || len(variants) != 2 {
			t.Fatalf("%s must document the leaf envelope and exact shared-router envelope", status)
		}
		leaf, early := variants[0].(map[string]any), variants[1].(map[string]any)
		leafRequired, earlyRequired := leaf["required"].([]any), early["required"].([]any)
		earlyProperties := early["properties"].(map[string]any)
		if len(leafRequired) != 2 || leafRequired[0] != "commitOutcome" || leafRequired[1] != "error" || early["additionalProperties"] != false || len(earlyRequired) != 1 || earlyRequired[0] != "error" || len(earlyProperties) != 1 || earlyProperties["error"].(map[string]any)["const"] != code {
			t.Fatalf("%s shared-router variant changed its exact safe fields or error", status)
		}
	}
	for _, status := range []string{"409", "429"} {
		schema := responses[status].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
		if schema["oneOf"] != nil || len(schema["required"].([]any)) != 2 {
			t.Fatalf("%s must retain only the native leaf envelope", status)
		}
	}
	for _, status := range []string{"403", "408"} {
		content := responses[status].(map[string]any)["content"].(map[string]any)
		if content["text/plain"].(map[string]any)["schema"].(map[string]any)["const"] != "identity.http.origin_denied\n" || status == "408" && content["application/json"] != nil {
			t.Fatalf("%s does not describe the exact shared CORS plaintext failure", status)
		}
	}
}

func TestAdminUserAnonymizeValidatesRequiredInputsAndCustody(t *testing.T) {
	for _, body := range []string{`{}`, `{"userID":"target-user"}`, `{"userID":"target-user","reason":null}`, `{"userID":"target-user","reason":"retention expired"}`, `{"userID":"target-user","reason":"retention-expired","password":null}`, `{"userID":"target-user","reason":"retention-expired","password":""}`, `{"userID":"target-user","reason":"retention-expired","legalHold":false}`, `{"userID":"target-user","reason":"retention-expired","network":"198.51.100.8"}`} {
		t.Run(body, func(t *testing.T) {
			n, rate, c := anonymizeFixture(t)
			h, _ := anonymizeHandler(t, c)
			w := serveAdminStatus(t, h, anonymizeRequest(body))
			if w.Code != 400 || n.calls != 0 || rate.calls != 0 {
				t.Fatalf("invalid body reached native: %d", w.Code)
			}
		})
	}
	for name, change := range map[string]func(*http.Request){
		"origin":        func(r *http.Request) { r.Header.Del("Origin") },
		"csrf":          func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
		"key":           func(r *http.Request) { r.Header.Del("Idempotency-Key") },
		"cookie":        func(r *http.Request) { r.Header.Del("Cookie") },
		"authorization": func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+adminStatusToken(3)) },
		"query":         func(r *http.Request) { r.URL.RawQuery = "userID=target-user" },
		"http":          func(r *http.Request) { r.TLS = nil },
	} {
		t.Run(name, func(t *testing.T) {
			n, rate, c := anonymizeFixture(t)
			h, _ := anonymizeHandler(t, c)
			r := anonymizeRequest(anonymizeBody)
			change(r)
			w := serveAdminStatus(t, h, r)
			if w.Code < 400 || n.calls != 0 || rate.calls != 0 {
				t.Fatalf("missing custody reached native: %d", w.Code)
			}
		})
	}
}

func TestAdminUserAnonymizeNoncommittedAndNativeErrorsNeverDiscloseReceipt(t *testing.T) {
	for _, tc := range []struct {
		name    string
		outcome identity.CommitOutcome
		err     error
		status  int
	}{
		{"unknown", identity.CommitOutcomeUnknown, nil, 503}, {"progress", identity.CommitOutcomeInProgress, nil, 409},
		{"conflict", identity.CommitOutcomeConflict, nil, 409}, {"not committed", identity.CommitOutcomeNotCommitted, nil, 409},
		{"denied", identity.CommitOutcomeInvalid, identity.ForbiddenError{}, 403}, {"backend", identity.CommitOutcomeCommitted, errors.New("private diagnostic"), 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, _, c := anonymizeFixture(t)
			n.err = tc.err
			n.change = func(r *identity.CommandResult) {
				r.Outcome = tc.outcome
				if tc.outcome != identity.CommitOutcomeCommitted {
					r.UserAnonymize = nil
					r.AuditEventID = ""
					if tc.outcome == identity.CommitOutcomeInProgress {
						r.RetryAfter = time.Second
					}
				}
			}
			h, _ := anonymizeHandler(t, c)
			w := serveAdminStatus(t, h, anonymizeRequest(anonymizeBody))
			var out map[string]json.RawMessage
			if w.Code != tc.status || json.Unmarshal(w.Body.Bytes(), &out) != nil || out["error"] == nil || out["cascadeID"] != nil || out["legalHold"] != nil || strings.Contains(w.Body.String(), "private") {
				t.Fatalf("non-success disclosed receipt: status=%d body=%s", w.Code, w.Body.String())
			}
		})
	}
}

func TestAdminUserAnonymizePreservesOnlyBoundMatchingNoncommittedErrors(t *testing.T) {
	for _, tc := range []struct {
		name        string
		outcome     identity.CommitOutcome
		err         error
		change      func(*identity.CommandResult)
		status      int
		correlation bool
	}{
		{"unknown", identity.CommitOutcomeUnknown, identity.UnknownCommitError{CommandID: adminStatusCommand}, nil, 503, true},
		{"in progress", identity.CommitOutcomeInProgress, identity.InProgressError{CommandID: adminStatusCommand, RetryAfter: time.Second}, nil, 409, true},
		{"conflict", identity.CommitOutcomeConflict, identity.ConflictError{CommandID: adminStatusCommand}, nil, 409, true},
		{"not committed", identity.CommitOutcomeNotCommitted, identity.NotCommittedError{CommandID: adminStatusCommand}, nil, 409, true},
		{"error only", identity.CommitOutcomeUnknown, identity.UnknownCommitError{CommandID: adminStatusCommand}, func(r *identity.CommandResult) { *r = identity.CommandResult{} }, 503, false},
		{"wrong target", identity.CommitOutcomeUnknown, identity.UnknownCommitError{CommandID: adminStatusCommand}, func(r *identity.CommandResult) { r.Binding.UserID = "other-user" }, 503, false},
		{"wrong error command", identity.CommitOutcomeUnknown, identity.UnknownCommitError{CommandID: "AgICAgICAgICAgICAgICAg"}, nil, 503, false},
		{"wrong error class", identity.CommitOutcomeUnknown, identity.ConflictError{CommandID: adminStatusCommand}, nil, 409, false},
		// An unbound in-progress error may yet commit, so it is unknown.
		{"wrong retry delay", identity.CommitOutcomeInProgress, identity.InProgressError{CommandID: adminStatusCommand, RetryAfter: 2 * time.Second}, nil, 503, false},
		{"committed with error", identity.CommitOutcomeCommitted, identity.UnknownCommitError{CommandID: adminStatusCommand}, nil, 503, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, _, c := anonymizeFixture(t)
			n.err = tc.err
			n.change = func(r *identity.CommandResult) {
				r.Outcome = tc.outcome
				if tc.outcome != identity.CommitOutcomeCommitted {
					r.UserAnonymize, r.AuditEventID = nil, ""
					if tc.outcome == identity.CommitOutcomeInProgress {
						r.RetryAfter = time.Second
					}
				}
				if tc.change != nil {
					tc.change(r)
				}
			}
			h, _ := anonymizeHandler(t, c)
			w := serveAdminStatus(t, h, anonymizeRequest(anonymizeBody))
			var out map[string]json.RawMessage
			if w.Code != tc.status || json.Unmarshal(w.Body.Bytes(), &out) != nil || out["error"] == nil || out["cascadeID"] != nil || out["legalHold"] != nil {
				t.Fatalf("native non-success changed safe envelope: status=%d body=%s", w.Code, w.Body.String())
			}
			if tc.correlation {
				wantOutcome := map[identity.CommitOutcome]string{identity.CommitOutcomeUnknown: "unknown", identity.CommitOutcomeInProgress: "in_progress", identity.CommitOutcomeConflict: "conflict", identity.CommitOutcomeNotCommitted: "not_committed"}[tc.outcome]
				if string(out["commandID"]) != `"`+adminStatusCommand+`"` || string(out["commitOutcome"]) != `"`+wantOutcome+`"` {
					t.Fatal("authorized noncommitted result lost original command and known outcome", w.Body.String())
				}
			} else {
				// An unbacked answer after admission may still describe a
				// commit, so a 503 is unknown; a typed 4xx refusal is none.
				// Neither echoes the owner's command.
				want := `"none"`
				if tc.status == http.StatusServiceUnavailable {
					want = `"unknown"`
				}
				if out["commandID"] != nil || string(out["commitOutcome"]) != want {
					t.Fatal("unverified or mismatched native result disclosed command correlation or misreported its outcome", w.Body.String())
				}
			}
		})
	}
}

func TestAdminUserAnonymizeAdmissionErrorsAndInvalidProjection(t *testing.T) {
	for _, tc := range []struct {
		name       string
		admissions int
		retry      time.Duration
		err        error
		status     int
		after      string
	}{
		{"missing", 0, 0, nil, 503, ""}, {"once", 2, 0, nil, 503, ""},
		{"limited", 1, 3 * time.Second, identityhttp.ErrRateLimited, 429, "3"},
		{"unavailable", 1, 0, errors.New("private diagnostic"), 503, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, rate, c := anonymizeFixture(t)
			n.admissions, rate.retry, rate.err = tc.admissions, tc.retry, tc.err
			h, _ := anonymizeHandler(t, c)
			w := serveAdminStatus(t, h, anonymizeRequest(anonymizeBody))
			if w.Code != tc.status || w.Header().Get("Retry-After") != tc.after || rate.calls > 1 || strings.Contains(w.Body.String(), "cascadeID") {
				t.Fatalf("admission failure changed outcome: %d", w.Code)
			}
		})
	}
	for name, change := range map[string]func(*identity.CommandResult){
		"target":          func(r *identity.CommandResult) { r.Binding.UserID = "another-user" },
		"tenant":          func(r *identity.CommandResult) { r.Binding.TenantID = "another-tenant" },
		"actor":           func(r *identity.CommandResult) { r.Binding.ActorID = "another-admin" },
		"missing receipt": func(r *identity.CommandResult) { r.UserAnonymize = nil },
		"completed":       func(r *identity.CommandResult) { r.UserAnonymize.Status = identity.RevocationCompleted },
	} {
		t.Run(name, func(t *testing.T) {
			n, _, c := anonymizeFixture(t)
			n.change = change
			h, _ := anonymizeHandler(t, c)
			w := serveAdminStatus(t, h, anonymizeRequest(anonymizeBody))
			if w.Code != 503 || strings.Contains(w.Body.String(), "cascadeID") {
				t.Fatal("invalid native projection became success")
			}
		})
	}
}

func TestAdminUserAnonymizeInputRedactionAndInvalidConfiguration(t *testing.T) {
	secret, err := primitive.NewSecret([]byte("SYNTHETIC-CANDIDATE"))
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	input := sessionhttp.AdminUserAnonymizeInput{Password: secret, Reason: "private-reason", Network: "198.51.100.7"}
	if b, err := json.Marshal(input); err == nil || len(b) != 0 {
		t.Fatal("credential input permits JSON export")
	}
	if b, err := input.MarshalText(); err == nil || len(b) != 0 {
		t.Fatal("credential input permits text export")
	}
	if got := fmt.Sprintf("%+v %#v", input, &input); strings.Contains(got, "private-reason") || strings.Contains(got, "198.51.100.7") || strings.Contains(got, "SYNTHETIC") {
		t.Fatal("credential input permits implicit formatting")
	}
	for name, change := range map[string]func(*sessionhttp.AdminUserAnonymizeConfig){
		"native":           func(c *sessionhttp.AdminUserAnonymizeConfig) { c.Native = (*anonymizeNative)(nil) },
		"rate":             func(c *sessionhttp.AdminUserAnonymizeConfig) { c.Rate = &anonymizeRate{} },
		"duration":         func(c *sessionhttp.AdminUserAnonymizeConfig) { c.MaximumDuration = 0 },
		"cookie":           func(c *sessionhttp.AdminUserAnonymizeConfig) { c.OriginalCookieName = "__Host-identity-account-slot-1" },
		"device":           func(c *sessionhttp.AdminUserAnonymizeConfig) { c.Device = session.BrowserDeviceConfig{} },
		"clock":            func(c *sessionhttp.AdminUserAnonymizeConfig) { c.Now = nil },
		"device collision": func(c *sessionhttp.AdminUserAnonymizeConfig) { c.OriginalCookieName = "__Host-identity_device" },
	} {
		t.Run(name, func(t *testing.T) {
			_, _, c := anonymizeFixture(t)
			change(&c)
			if _, err := sessionhttp.NewAdminUserAnonymizeFeature(c); err == nil {
				t.Fatal("invalid configuration accepted")
			}
		})
	}
}
