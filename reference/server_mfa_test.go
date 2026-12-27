package reference

import (
	"context"
	"errors"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestMFATransportRequiresExplicitNativeSelection(t *testing.T) {
	if h, err := composeMFAHTTP(StoreConfiguration{}, nil, nil); err != nil || h != nil {
		t.Fatal("unselected HTTP acquired owners", err)
	}
	c := StoreConfiguration{HTTPMFA: &HTTPMFAConfiguration{TOTPVerify: true}}
	if h, err := composeMFAHTTP(c, nil, nil); err == nil || h != nil {
		t.Fatal("unconfigured MFA HTTP exposed completion")
	}
	if err := (&storeState{}).composeFeatureStores(c, ReferenceDependencies{}); err == nil {
		t.Fatal("selected MFA silently disappeared in recovery-only graph")
	}
}

func TestOTPTransportRequiresSelectedNativeOwners(t *testing.T) {
	c := StoreConfiguration{HTTPMFA: &HTTPMFAConfiguration{PasswordOTPVerify: true}}
	if h, err := composeMFAHTTP(c, nil, nil); err == nil || h != nil {
		t.Fatal("missing native OTP graph exposed HTTP")
	}
	if err := (&storeState{}).composeFeatureStores(c, ReferenceDependencies{}); err == nil {
		t.Fatal("selected OTP silently disappeared in recovery-only graph")
	}
}

func TestOTPSendTransportRequiresSelectedNativeOwners(t *testing.T) {
	c := StoreConfiguration{HTTPMFA: &HTTPMFAConfiguration{PasswordOTPSend: true}}
	if h, err := composeMFAHTTP(c, nil, nil); err == nil || h != nil {
		t.Fatal("missing native OTP graph exposed sending HTTP")
	}
	if err := (&storeState{}).composeFeatureStores(c, ReferenceDependencies{}); err == nil {
		t.Fatal("selected sending silently disappeared in recovery-only graph")
	}
}

func TestMFAListHTTPRequiresExplicitNativeSelection(t *testing.T) {
	if owner, err := composeMFAListHTTP(StoreConfiguration{}, nil, nil, nil, nil); err != nil || owner != nil {
		t.Fatal("unselected listing acquired HTTP", err)
	}
	c := StoreConfiguration{HTTPMFAList: &HTTPMFAListConfiguration{}}
	if owner, err := composeMFAListHTTP(c, nil, nil, nil, nil); err == nil || owner != nil {
		t.Fatal("missing listing owners exposed HTTP")
	}
	if err := (&storeState{}).composeFeatureStores(c, ReferenceDependencies{}); err == nil {
		t.Fatal("selected listing disappeared in recovery-only graph")
	}
}

func TestMFAListClosedGraphWithholdsMetadata(t *testing.T) {
	s := &Server{state: &storeState{closed: true}}
	h := s.guardSessionLifetime(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { t.Fatal("closed graph reached list owner") }))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://login.example/v1/mfa/list", nil))
	if w.Code != 503 || !strings.Contains(w.Body.String(), `"error":"unavailable"`) || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" {
		t.Fatal("closed listing graph disclosed metadata or lost denial")
	}
}

func TestMFAEnrollmentHTTPRequiresSelectedNativeOwners(t *testing.T) {
	if h, err := composeMFAEnrollmentHTTP(StoreConfiguration{}, nil, nil, nil); err != nil || h != nil {
		t.Fatal("unselected enrollment acquired HTTP authority")
	}
	c := StoreConfiguration{HTTPMFAEnrollment: &HTTPMFAEnrollmentConfiguration{Confirmation: true}}
	if h, err := composeMFAEnrollmentHTTP(c, nil, nil, nil); err == nil || h != nil {
		t.Fatal("missing native owners exposed enrollment")
	}
	if err := (&storeState{}).composeFeatureStores(c, ReferenceDependencies{}); err == nil {
		t.Fatal("selected enrollment silently disappeared")
	}
}

func TestActiveStepUpHTTPRequiresSelectedNativeOwners(t *testing.T) {
	if h, err := composeMFAActiveStepUpHTTP(StoreConfiguration{}, nil, nil); err != nil || h != nil {
		t.Fatal("unselected step-up acquired transport authority")
	}
	c := StoreConfiguration{HTTPMFAActiveStepUp: &HTTPMFAActiveStepUpConfiguration{}}
	if h, err := composeMFAActiveStepUpHTTP(c, nil, nil); err == nil || h != nil {
		t.Fatal("missing active factor owner exposed step-up")
	}
	if err := (&storeState{}).composeFeatureStores(c, ReferenceDependencies{}); err == nil {
		t.Fatal("selected step-up disappeared in recovery-only graph")
	}
}

func TestActiveStepUpClosedGraphPreservesResponse(t *testing.T) {
	h := &mfaEnrollmentLifetimeHandler{state: &storeState{closed: true}, operation: "identity.mfa.totp-verify", next: http.NotFoundHandler(), stepup: true}
	r := httptest.NewRequest(http.MethodPost, "https://login.example/v1/mfa/totp-verify", nil)
	r.Header.Set("X-MFA-Variant", "step-up")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 503 || !strings.Contains(w.Body.String(), `"verified":false`) || strings.Contains(w.Body.String(), `"activated"`) || strings.Contains(w.Body.String(), `"proofID"`) {
		t.Fatal("graph shutdown changed step-up response or disclosed proof")
	}
}

func TestRegenerationHTTPRequiresSelectedNativeOwners(t *testing.T) {
	if h, err := composeMFARecoveryRegenerationHTTP(StoreConfiguration{}, ReferenceDependencies{}, nil, nil); err != nil || h != nil {
		t.Fatal("unselected replacement acquired HTTP")
	}
	c := StoreConfiguration{HTTPMFARecoveryRegeneration: &HTTPMFARecoveryRegenerationConfiguration{}}
	if h, err := composeMFARecoveryRegenerationHTTP(c, ReferenceDependencies{}, nil, nil); err == nil || h != nil {
		t.Fatal("missing native replacement owner exposed route")
	}
	if err := (&storeState{}).composeFeatureStores(c, ReferenceDependencies{}); err == nil {
		t.Fatal("selected replacement disappeared")
	}
}

func TestMFAEnrollmentClosedGraphPreservesOperationResponse(t *testing.T) {
	for _, operation := range []string{"identity.mfa.totp-uri", "identity.mfa.totp-verify", "identity.mfa.recovery-regenerate"} {
		h := &mfaEnrollmentLifetimeHandler{state: &storeState{closed: true}, operation: operation, next: http.NotFoundHandler()}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "https://login.example/v1/mfa/totp-verify", nil))
		field := "disclosed"
		if operation == "identity.mfa.totp-verify" {
			field = "activated"
		}
		if operation == "identity.mfa.recovery-regenerate" {
			field = "regenerated"
		}
		if w.Code != 503 || !strings.Contains(w.Body.String(), `"`+field+`":false`) || strings.Contains(w.Body.String(), `"enabled"`) {
			t.Fatal("graph shutdown changed operation wire contract")
		}
	}
}

func TestMFAEnrollmentHTTPPreservesHooksAndGraphLifetime(t *testing.T) {
	lifetime, cancel := context.WithCancel(t.Context())
	defer cancel()
	state := &storeState{lifetime: lifetime, features: &featureState{composed: true, ready: true, timeout: time.Second}}
	entered, finished := make(chan struct{}), make(chan struct{})
	var hook atomic.Bool
	inner, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[bool]{MaximumDuration: time.Second,
		Decode:       func(*http.Request) (bool, error) { return true, nil },
		Authenticate: func(_ *http.Request, b bool) (bool, error) { return b, nil },
		Admit:        func(*http.Request, bool) error { return nil },
		Handle:       func(_ http.ResponseWriter, r *http.Request, _ bool) { close(entered); <-r.Context().Done() },
		Reject:       func(http.ResponseWriter, *http.Request, error) { t.Error("unexpected pipeline denial") },
	})
	if err != nil {
		t.Fatal(err)
	}
	h, err := (&mfaEnrollmentLifetimeHandler{state: state, next: inner}).WithOperationMiddleware([]identityhttp.MiddlewareDescriptor{{Owner: "identity/reference", Middleware: identityhttp.Middleware{Name: "enrollment-hook", Phase: identityhttp.MiddlewareBeforeAuth, Order: 1, Handler: func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hook.Store(true); next.ServeHTTP(w, r) })
	}}}})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		defer close(finished)
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "https://login.example/v1/mfa/enable", nil))
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		cancel()
		<-finished
		t.Fatal("owned operation did not enter")
	}
	state.mu.Lock()
	active := state.active
	state.closed = true
	state.mu.Unlock()
	cancel()
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("graph cancellation did not terminate request")
	}
	state.mu.Lock()
	remaining := state.active
	state.mu.Unlock()
	if !hook.Load() || active != 1 || remaining != 0 {
		t.Fatal("pipeline hooks or graph drain ownership lost")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "https://login.example/v1/mfa/enable", nil))
	if w.Code != 503 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("closed graph retained enrollment authority")
	}
}

func TestPhoneOTPTOTPRouteBindsTheSigninActor(t *testing.T) {
	query := kernel.CommandQueryPolicy{PolicyVersion: 9}
	c := StoreConfiguration{
		OTP:                &OTPSendConfiguration{Signin: &otppg.SigninConfig{Coordinator: kernel.CoordinatorConfig{QueryPolicy: &query, AdmissionPolicy: &query}}, PreAuth: &OTPPreAuthConfiguration{ActorID: "preauth-service", Origin: "https://login.example", CallbackURL: "https://login.example/reset"}},
		PhoneOTPSignin:     &PhoneOTPSigninConfiguration{TOTP: &PhoneOTPTOTPConfiguration{}},
		HTTPPhoneOTPSignin: &HTTPPhoneOTPSigninConfiguration{ActorID: "AAAAAAAAAAAAAAAAAAAAAw"},
	}
	base := &preAuthHTTPState{deployment: browserFlowDeployment{Origin: "https://login.example"}}
	for name, row := range map[string]struct {
		actor  identity.ActorID
		accept bool
	}{
		"signin actor":   {"AAAAAAAAAAAAAAAAAAAAAw", true},
		"pre-auth actor": {"preauth-service", false},
		"other actor":    {"AAAAAAAAAAAAAAAAAAAAAg", false},
	} {
		profile, err := phoneOTPTOTPHTTPProfile(c, base, HTTPMFAConfiguration{PhoneOTPTOTPVerify: true, ActorID: row.actor, PolicyRevision: 9})
		if (err == nil) != row.accept || (profile != nil) != row.accept {
			t.Fatal("phone OTP TOTP route actor binding", name, err)
		}
	}
	noCallback := c
	preauth := *c.OTP.PreAuth
	preauth.CallbackURL = ""
	otp := *c.OTP
	otp.PreAuth = &preauth
	noCallback.OTP = &otp
	if _, err := phoneOTPTOTPHTTPProfile(noCallback, base, HTTPMFAConfiguration{PhoneOTPTOTPVerify: true, ActorID: "AAAAAAAAAAAAAAAAAAAAAw", PolicyRevision: 9}); err == nil {
		t.Fatal("phone OTP TOTP route accepted a pre-auth deployment without a callback")
	}
}

func TestPhoneAndPasswordTOTPRoutesShareOneActor(t *testing.T) {
	query := kernel.CommandQueryPolicy{PolicyVersion: 9}
	base := &preAuthHTTPState{deployment: browserFlowDeployment{Origin: "https://login.example"}}
	configure := func(passwordActor, phoneActor identity.ActorID) StoreConfiguration {
		return StoreConfiguration{
			OTP:                &OTPSendConfiguration{Signin: &otppg.SigninConfig{Coordinator: kernel.CoordinatorConfig{QueryPolicy: &query, AdmissionPolicy: &query}}, PreAuth: &OTPPreAuthConfiguration{ActorID: "preauth-service", Origin: "https://login.example", CallbackURL: "https://login.example/reset"}},
			PhoneOTPSignin:     &PhoneOTPSigninConfiguration{TOTP: &PhoneOTPTOTPConfiguration{}},
			HTTPPhoneOTPSignin: &HTTPPhoneOTPSigninConfiguration{ActorID: phoneActor},
			PasswordSignin: &PasswordSigninConfiguration{PreAuth: &PasswordPreAuthConfiguration{ActorID: passwordActor, Origin: "https://login.example", CallbackURL: "https://login.example/reset"},
				Native: passwordpg.SigninConfig{Coordinator: kernel.CoordinatorConfig{QueryPolicy: &query, AdmissionPolicy: &query}}, MFA: &passwordpg.MFAChallengeConfig{}, TOTP: &PasswordTOTPConfiguration{}},
		}
	}
	selected := HTTPMFAConfiguration{PasswordTOTPVerify: true, PhoneOTPTOTPVerify: true, ActorID: "AAAAAAAAAAAAAAAAAAAAAw", PolicyRevision: 9}
	shared := configure("AAAAAAAAAAAAAAAAAAAAAw", "AAAAAAAAAAAAAAAAAAAAAw")
	if _, err := passwordTOTPHTTPProfileFor(shared, base, selected); err != nil {
		t.Fatal("shared actor refused the password route", err)
	}
	if _, err := phoneOTPTOTPHTTPProfile(shared, base, selected); err != nil {
		t.Fatal("shared actor refused the phone route", err)
	}
	split := configure("AAAAAAAAAAAAAAAAAAAAAw", "AAAAAAAAAAAAAAAAAAAAAg")
	if _, err := passwordTOTPHTTPProfileFor(split, base, selected); err != nil {
		t.Fatal("password route refused its own actor", err)
	}
	_, err := phoneOTPTOTPHTTPProfile(split, base, selected)
	var invalid identity.InvalidInputError
	if !errors.As(err, &invalid) || invalid.Field != "reference_http_mfa_phone_otp_actor" {
		t.Fatal("split phone and password actors not refused with a clear field", err)
	}
}

// The HTTP OTP step-up selects only purposes the native OTP step-up issues,
// never organization deletion, and only native allowed origins.
func TestOTPActiveStepUpHTTPRequiresSelectedNativeOwners(t *testing.T) {
	if h, err := composeMFAOTPActiveStepUpHTTP(StoreConfiguration{}, nil, nil); err != nil || h != nil {
		t.Fatal("an unselected OTP step-up acquired transport authority")
	}
	selected := StoreConfiguration{HTTPMFAOTPActiveStepUp: &HTTPMFAOTPActiveStepUpConfiguration{}}
	if h, err := composeMFAOTPActiveStepUpHTTP(selected, nil, nil); err == nil || h != nil {
		t.Fatal("a missing OTP step-up owner exposed the arms")
	}
	native := mfapg.OTPActiveStepUpConfig{AllowedOrigins: []string{"https://login.example"}, OrganizationActions: []auth.Purpose{"identity.organization.archive"}}
	base := StoreConfiguration{
		MFAOTPEnrollment: &MFAOTPEnrollmentConfiguration{ActiveStepUp: &MFAOTPActiveStepUpConfiguration{Native: native}},
		Session:          &SessionConfiguration{Native: sessionpg.SignOutServiceConfig{Execution: sessionpg.IssueExecutorConfig{Clock: clock.System{}}}},
		HTTPRate:         &HTTPRateConfiguration{MaximumDuration: time.Second},
		OTP:              &OTPSendConfiguration{},
	}
	owner := &mfaOTPEnrollmentState{active: &mfapg.OTPActiveStepUpService{}}
	rate := &httpRateState{limiter: &identityhttp.AuthRateLimiter{}}
	for name, h := range map[string]HTTPMFAOTPActiveStepUpConfiguration{
		"organization delete": {Purposes: []auth.Purpose{"identity.organization.delete"}, TrustedOrigins: []identityhttp.Origin{"https://login.example"}},
		"unissued action":     {Purposes: []auth.Purpose{"identity.organization.restore"}, TrustedOrigins: []identityhttp.Origin{"https://login.example"}},
		"unissued purpose":    {Purposes: []auth.Purpose{"identity.mfa.disable"}, TrustedOrigins: []identityhttp.Origin{"https://login.example"}},
		"foreign origin":      {Purposes: []auth.Purpose{"identity.organization.archive"}, TrustedOrigins: []identityhttp.Origin{"https://other.example"}},
		"no purpose":          {TrustedOrigins: []identityhttp.Origin{"https://login.example"}},
	} {
		c := base
		c.HTTPMFAOTPActiveStepUp = &h
		if got, err := composeMFAOTPActiveStepUpHTTP(c, owner, rate); err == nil || got != nil {
			t.Fatal("an OTP step-up HTTP selection the native owner withholds was composed", name)
		}
	}
}
