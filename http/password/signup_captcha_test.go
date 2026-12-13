package passwordhttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
)

type signupCaptchaWork struct {
	*signupWork
	token string
}

func (s *signupCaptchaWork) Signup(ctx context.Context, r password.SignupRequest) (password.SignupResult, error) {
	s.token = string(r.CaptchaToken)
	return s.signupWork.Signup(ctx, r)
}

func TestSignupCaptchaIsSelectedAndExactlyBorrowed(t *testing.T) {
	const body = `{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","email":"person@EXAMPLE.test","password":" synthetic-password ","callbackURL":""`
	const token = " synthetic-provider-captcha "
	for _, tc := range []struct {
		name, field string
		selected    bool
		want        int
	}{
		{"legacy", "", false, http.StatusOK},
		{"unselected token", `,"captchaToken":"` + token + `"`, false, http.StatusBadRequest},
		{"selected exact token", `,"captchaToken":"` + token + `"`, true, http.StatusOK},
		{"missing", "", true, http.StatusBadRequest},
		{"null", `,"captchaToken":null`, true, http.StatusBadRequest},
		{"empty", `,"captchaToken":""`, true, http.StatusBadRequest},
		{"not a string", `,"captchaToken":true`, true, http.StatusBadRequest},
		{"duplicate", `,"captchaToken":"abc","captchaToken":"def"`, true, http.StatusBadRequest},
		{"over 8192 UTF-8 bytes", `,"captchaToken":"` + strings.Repeat("é", 4097) + `"`, true, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, c, work, device := newSignup(t)
			c.RequireCaptcha = tc.selected
			c.Network.Limits.MaximumBodyBytes = 16 << 10
			c.Network.Limits.MaximumDecodedBytes = 16 << 10
			native := &signupCaptchaWork{signupWork: work}
			c.Service = native
			r := signupRequest(f, device)
			r.Body = signupBody(r, body+tc.field+"}")
			w := serveSignup(t, c, r)
			if w.Code != tc.want || strings.Contains(w.Body.String(), token) {
				t.Fatalf("unexpected signup result: status %d", w.Code)
			}
			if tc.want != http.StatusOK {
				if work.calls != 0 || work.reads != 0 || f.rate.calls != 0 {
					t.Fatal("invalid CAPTCHA input reached native admission")
				}
				return
			}
			want := ""
			if tc.selected {
				want = token
			}
			if work.calls != 1 || native.token != want || !bytes.Equal(work.last.CaptchaToken, make([]byte, len(want))) {
				t.Fatal("handler changed borrowed CAPTCHA custody or retained it after return")
			}
		})
	}
}

func newUsernameSignupCaptcha(t *testing.T) (*changeFixture, passwordhttp.SignupConfig, *signupCaptchaWork, *http.Request) {
	t.Helper()
	f, c, work, device := newSignup(t)
	query, flow, err := work.result.Recovery.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	query.OperationID = "identity.username.signup"
	work.result.Recovery, err = password.NewSignupRecovery(query, flow)
	if err != nil {
		t.Fatal(err)
	}
	native := &signupCaptchaWork{signupWork: work}
	c.Service, c.RequireCaptcha = native, true
	c.Network.Limits.MaximumBodyBytes = 32 << 10
	c.Network.Limits.MaximumDecodedBytes = 32 << 10
	r := signupRequest(f, device)
	r.URL.Path, r.RequestURI = "/v1/username/signup", "/v1/username/signup"
	return f, c, native, r
}

func usernameSignupCaptchaBody(field string) string {
	return `{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","email":"person@EXAMPLE.test","username":"Straße","password":" synthetic-password ","callbackURL":""` + field + `}`
}

func TestUsernameSignupCaptchaPreservesOriginalInputAndNeutralHistory(t *testing.T) {
	const token = " synthetic-username-provider-response \t"
	encoded, err := json.Marshal(token)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"fresh", "replayed", "denied", "native error", "cancelled", "unknown"} {
		t.Run(mode, func(t *testing.T) {
			f, c, work, request := newUsernameSignupCaptcha(t)
			want := http.StatusServiceUnavailable
			switch mode {
			case "fresh":
				want = http.StatusOK
			case "replayed":
				work.result.Replayed, want = true, http.StatusOK
			case "denied":
				work.result.Outcome = identity.CommitOutcomeNotCommitted
				work.result.VerificationRequired, want = false, http.StatusForbidden
			case "native error":
				work.err = errors.New(token)
			case "cancelled":
				ctx, cancel := context.WithCancel(request.Context())
				defer cancel()
				request, work.cancel = request.WithContext(ctx), cancel
			case "unknown":
				work.result.Outcome = identity.CommitOutcomeUnknown
				work.result.VerificationRequired = false
			}
			handler, err := passwordhttp.NewUsernameSignupHandler(c)
			if err != nil {
				t.Fatal("username CAPTCHA selection rejected", err)
			}
			if work.calls != 0 || work.reads != 0 || f.rate.calls != 0 {
				t.Fatal("username CAPTCHA construction performed native IO")
			}
			request.Body = signupBody(request, usernameSignupCaptchaBody(`,"remember":true,"captchaToken":`+string(encoded)))
			out := signupRecorder(handler, request)
			if out.Code != want || work.calls != 1 || work.reads != 1 || f.rate.calls != 2 {
				t.Fatalf("username CAPTCHA dispatch: status %d, want %d", out.Code, want)
			}
			key, err := identity.NewIdempotencyKey([]byte("Original-Custody_001"))
			if err != nil {
				t.Fatal(err)
			}
			last := work.last
			keyDigest, err := key.Digest([32]byte{1})
			if err != nil {
				t.Fatal(err)
			}
			gotDigest, err := last.IdempotencyKey.Digest([32]byte{1})
			if err != nil || gotDigest != keyDigest {
				t.Fatal("username CAPTCHA changed original retry key")
			}
			for name, values := range map[string][2]string{
				"token":    {work.token, token},
				"username": {last.Username, "Straße"},
				"email":    {string(last.Email), "person@EXAMPLE.test"},
				"flow":     {string(last.PreAuthID), "AQEBAQEBAQEBAQEBAQEBAQ"},
				"tenant":   {string(last.TenantID), "tenant-a"},
				"cookie":   {last.Cookie.Token(), f.wire},
				"network":  {last.Network, "198.51.100.7"},
				"origin":   {last.Origin, string(c.Origin)},
				"callback": {last.CallbackURL, c.CallbackURL},
				"action":   {string(last.Caller.Request.Action), "identity.username.signup"},
				"resource": {string(last.Caller.Request.Resource.ID), "identity.username.signup"},
			} {
				if values[0] != values[1] {
					t.Fatalf("username CAPTCHA changed original %s", name)
				}
			}
			if !work.rawMatches || last.Device == "" || len(last.DeliveryLocales) != 0 {
				t.Fatal("username CAPTCHA changed password, device or delivery locale custody")
			}
			remember, err := session.ResolveRememberPolicy(session.PersistentSession, c.Lifetime)
			if err != nil || last.RememberPolicy != remember {
				t.Fatal("username CAPTCHA changed original remember choice")
			}
			if last.Password.Len() != 0 || len(last.CaptchaToken) != len(token) || !bytes.Equal(last.CaptchaToken, make([]byte, len(token))) {
				t.Fatal("username CAPTCHA retained password or borrowed provider bytes")
			}
			var response passwordhttp.SignupResponse
			if json.Unmarshal(out.Body.Bytes(), &response) != nil || response.Replayed != work.result.Replayed || response.CommandID == "" || response.Recovery == nil || response.VerificationRequired != (want == http.StatusOK) {
				t.Fatal("username CAPTCHA changed neutral command history")
			}
			for _, forbidden := range []string{"captchaToken", "synthetic-username-provider-response", "synthetic-password", "Straße", "person@", "Original-Custody_001"} {
				if strings.Contains(out.Body.String(), forbidden) {
					t.Fatal("username CAPTCHA disclosed original input")
				}
			}
			if out.Header().Get("Set-Cookie") != "" || out.Header().Get("X-CSRF-Token") != "" || out.Header().Get("X-MFA-Token") != "" {
				t.Fatal("username CAPTCHA signup released credentials")
			}
		})
	}
}

func TestUsernameSignupCaptchaClosedInputAndExplicitSelection(t *testing.T) {
	for _, tc := range []struct {
		name, field        string
		selected, accepted bool
	}{
		{"missing", "", true, false},
		{"null", `,"captchaToken":null`, true, false},
		{"empty", `,"captchaToken":""`, true, false},
		{"type", `,"captchaToken":true`, true, false},
		{"invalid UTF-8", ",\"captchaToken\":\"" + string([]byte{0xff}) + "\"", true, false},
		{"unpaired surrogate", `,"captchaToken":"\ud800"`, true, false},
		{"duplicate", `,"captchaToken":"a","captchaToken":"b"`, true, false},
		{"unknown", `,"captchaToken":"a","target":"other"`, true, false},
		{"one byte", `,"captchaToken":"a"`, true, true},
		{"8192 UTF-8 bytes", `,"captchaToken":"` + strings.Repeat("é", 4096) + `"`, true, true},
		{"over byte bound", `,"captchaToken":"` + strings.Repeat("é", 4097) + `"`, true, false},
		{"ordinary", "", false, true},
		{"unselected input", `,"captchaToken":"a"`, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, c, work, request := newUsernameSignupCaptcha(t)
			c.RequireCaptcha = tc.selected
			handler, err := passwordhttp.NewUsernameSignupHandler(c)
			if err != nil {
				t.Fatal("username CAPTCHA selection rejected", err)
			}
			request.Body = signupBody(request, usernameSignupCaptchaBody(tc.field))
			out := signupRecorder(handler, request)
			if tc.accepted {
				if out.Code != http.StatusOK || work.calls != 1 || work.reads != 1 || f.rate.calls != 2 {
					t.Fatal("bounded selected username signup rejected", out.Code)
				}
				var input struct{ CaptchaToken string }
				if json.Unmarshal([]byte(usernameSignupCaptchaBody(tc.field)), &input) != nil || work.token != input.CaptchaToken || !bytes.Equal(work.last.CaptchaToken, make([]byte, len(input.CaptchaToken))) {
					t.Fatal("username signup changed or retained bounded token input")
				}
			} else if out.Code != http.StatusBadRequest || work.calls != 0 || work.reads != 0 || f.rate.calls != 0 {
				t.Fatal("invalid username CAPTCHA reached external admission", out.Code)
			}
		})
	}
}

func TestUsernameSignupCaptchaWireDocumentsOnlySelectedWriteOnlyField(t *testing.T) {
	for _, selected := range []bool{false, true} {
		_, c, work, request := newUsernameSignupCaptcha(t)
		c.RequireCaptcha = selected
		feature, err := passwordhttp.NewUsernameFeature(passwordhttp.UsernameFeatureConfig{Signup: &c})
		if err != nil {
			t.Fatal("username CAPTCHA feature rejected", err)
		}
		handler, document, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Username signup", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Paths map[string]map[string]struct {
				OperationID string
				RequestBody struct {
					Content map[string]struct {
						Schema struct {
							Required             []string
							AdditionalProperties *bool
							Properties           map[string]struct {
								Type                 string
								MinLength, MaxLength int
								WriteOnly            bool
							}
						}
					}
				}
				Responses json.RawMessage
			}
		}
		if err := json.Unmarshal(document.JSON(), &doc); err != nil {
			t.Fatal(err)
		}
		op := doc.Paths["/v1/username/signup"]["post"]
		schema := op.RequestBody.Content["application/json"].Schema
		field, present := schema.Properties["captchaToken"]
		if len(doc.Paths) != 1 || op.OperationID != "identity.username.signup" || schema.AdditionalProperties == nil || *schema.AdditionalProperties || present != selected || slices.Contains(schema.Required, "captchaToken") != selected || field.WriteOnly != selected || !slices.Contains(schema.Required, "username") || !slices.Contains(schema.Required, "email") {
			t.Fatal("selected username CAPTCHA request contract mismatch")
		}
		if selected && (field.Type != "string" || field.MinLength != 1 || field.MaxLength != 8192) || bytes.Contains(op.Responses, []byte("captchaToken")) {
			t.Fatal("username CAPTCHA bounds or write-only output mismatch")
		}
		fieldJSON := ""
		if selected {
			fieldJSON = `,"captchaToken":"a"`
		}
		request.Body = signupBody(request, usernameSignupCaptchaBody(fieldJSON))
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, request)
		if out.Code != http.StatusOK || work.calls != 1 {
			t.Fatal("documented username CAPTCHA handler did not execute", out.Code)
		}
	}
}

func TestUsernameSignupCaptchaKeepsDeliveryLocalesUnavailable(t *testing.T) {
	f, c, work, _ := newUsernameSignupCaptcha(t)
	c.DeliveryLocales = &passwordhttp.SignupDeliveryLocaleConfig{SupportedLocales: []string{"en"}, DefaultLocale: "en"}
	if handler, err := passwordhttp.NewUsernameSignupHandler(c); handler != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("username CAPTCHA enabled email-only delivery locales")
	}
	if work.calls != 0 || work.reads != 0 || f.rate.calls != 0 {
		t.Fatal("unsupported username locale selection performed native IO")
	}
}

func TestSignupCaptchaWireDocumentsOnlySelectedWriteOnlyField(t *testing.T) {
	for _, selected := range []bool{false, true} {
		_, c, _, _ := newSignup(t)
		c.RequireCaptcha = selected
		_, document := signupLocalizedDocument(t, c, nil)
		var doc struct {
			Paths map[string]map[string]struct {
				RequestBody struct {
					Content map[string]struct {
						Schema struct {
							Required   []string
							Properties map[string]struct{ WriteOnly bool }
						}
					}
				}
			}
		}
		if err := json.Unmarshal(document, &doc); err != nil {
			t.Fatal(err)
		}
		schema := doc.Paths["/v1/password/signup"]["post"].RequestBody.Content["application/json"].Schema
		field, present := schema.Properties["captchaToken"]
		required := false
		for _, name := range schema.Required {
			required = required || name == "captchaToken"
		}
		if present != selected || required != selected || field.WriteOnly != selected {
			t.Fatalf("selected CAPTCHA request contract mismatch: selected=%t", selected)
		}
	}
}
