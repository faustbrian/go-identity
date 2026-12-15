package session_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

const bearerRetryKeyMarker = "browser-retry-key-v1"

func bearerAuthorizeKey(t testing.TB, raw string) session.BearerAuthorizeKey {
	t.Helper()
	key, err := session.NewBearerAuthorizeKey([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func bearerAuthorizationRequest(t testing.TB, record session.Session) (session.BearerIssuanceTarget, session.BearerAuthorizeRequest) {
	t.Helper()
	spec, err := record.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	target, err := session.NewBearerIssuanceTarget("https://app.example", spec.Audience, session.BearerTransportBody)
	if err != nil {
		t.Fatal(err)
	}
	return target, session.BearerAuthorizeRequest{SessionID: spec.SessionID, SessionVersion: session.SessionVersion(spec.Version), Audience: target.Audience(), Origin: target.Origin(), Lifetime: 5 * time.Minute, Transport: target.Transport(), IdempotencyKey: bearerAuthorizeKey(t, bearerRetryKeyMarker)}
}

func TestBearerIssuancePreparationRetainsOriginalAuthorityAndExpiry(t *testing.T) {
	service, request, clock, observed, _, _ := validationFixture(t)
	target, authorize := bearerAuthorizationRequest(t, observed.Session)
	get, err := service.Get(t.Context(), request)
	if err != nil || !get.Authenticated {
		t.Fatal("original browser source not admitted", err)
	}
	source, err := service.PrepareBearerIssuanceSource(get, target, authorize)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := source.Bindings()
	if err != nil || plan.Session != get.Session || plan.Target != target || plan.Lifetime != authorize.Lifetime || !plan.IssuedAt.Equal(clock.now) || !plan.ExpiresAt.Equal(clock.now.Add(time.Minute)) || !plan.BearerExpiresAt.Equal(clock.now.Add(authorize.Lifetime)) {
		t.Fatal("preparation changed source, target, requested lifetime or bounded deadlines", err)
	}
	clientKey, err := identity.NewIdempotencyKey([]byte(bearerRetryKeyMarker))
	if err != nil {
		t.Fatal(err)
	}
	wantKeyDigest, err := clientKey.Digest([32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	gotKeyDigest, err := plan.RequestKey.Digest([32]byte{1})
	if err != nil || gotKeyDigest != wantKeyDigest {
		t.Fatal("preparation did not preserve the separate client retry key", err)
	}
	if _, exists := reflect.TypeFor[session.BearerIssuanceSourceSpec]().FieldByName("CommandID"); exists {
		t.Fatal("portable source must not assign native command identity")
	}
	for _, value := range []any{authorize, plan, source} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			if strings.Contains(fmt.Sprintf(verb, value), bearerRetryKeyMarker) {
				t.Fatal("request-key custody escaped diagnostics")
			}
		}
		if _, err := json.Marshal(value); !errors.Is(err, session.ErrSecretSerialization) {
			t.Fatal("request-key envelope allowed implicit serialization", err)
		}
	}
	if source.ValidateAt(get.ValidUntil().Add(-time.Nanosecond)) != nil {
		t.Fatal("original source validity was lost")
	}
	if !errors.Is(source.ValidateAt(get.ValidUntil()), session.ErrUnauthenticated) {
		t.Fatal("preparation renewed original read validity")
	}
	clock.now = get.ValidUntil()
	if got, err := service.PrepareBearerIssuanceSource(get, target, authorize); !errors.Is(err, session.ErrUnauthenticated) || got != (session.BearerIssuanceSource{}) {
		t.Fatal("expired original admission prepared another source", err)
	}
}

func TestBearerIssuancePreparationCapsContinuationAtOriginalFreshness(t *testing.T) {
	service, request, clock, observed, _, _ := validationFixture(t)
	target, authorize := bearerAuthorizationRequest(t, observed.Session)
	spec, _ := observed.Session.Bindings()
	clock.now = spec.Authentication.Proof.IssuedAt.Add(14*time.Minute + 40*time.Second)
	observed.ReadStartedAt, observed.ValidUntil = clock.now, clock.now.Add(20*time.Second)
	get, err := service.Get(t.Context(), request)
	if err != nil || !get.Authenticated {
		t.Fatal(err)
	}
	source, err := service.PrepareBearerIssuanceSource(get, target, authorize)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := source.Bindings()
	if err != nil || !plan.ExpiresAt.Equal(spec.Authentication.Proof.IssuedAt.Add(15*time.Minute)) {
		t.Fatal("authorization reset original authentication freshness", err)
	}
	clock.now = spec.Authentication.Proof.IssuedAt.Add(15 * time.Minute)
	observed.ReadStartedAt, observed.ValidUntil = clock.now, clock.now.Add(20*time.Second)
	get, err = service.Get(t.Context(), request)
	if err != nil || !get.Authenticated {
		t.Fatal("base session should remain usable independently", err)
	}
	if got, err := service.PrepareBearerIssuanceSource(get, target, authorize); !errors.Is(err, session.ErrUnauthenticated) || got != (session.BearerIssuanceSource{}) {
		t.Fatal("stale authentication prepared bearer authorization", err)
	}
}

func TestBearerIssuancePreparationDeniesForgedForeignAndBearerAdmissions(t *testing.T) {
	service, request, _, observed, config, reader := validationFixture(t)
	target, authorize := bearerAuthorizationRequest(t, observed.Session)
	get, err := service.Get(t.Context(), request)
	if err != nil || !get.Authenticated {
		t.Fatal(err)
	}
	foreign, err := session.NewSessionService(reader, config)
	if err != nil {
		t.Fatal(err)
	}
	wrong := authorize
	wrong.SessionVersion++
	changed := get
	changed.NeedsRefresh = !changed.NeedsRefresh
	for _, test := range []struct {
		name    string
		owner   *session.SessionService
		get     session.GetResult
		request session.BearerAuthorizeRequest
	}{
		{"forged", service, session.GetResult{Authenticated: true, Session: get.Session}, authorize},
		{"foreign", foreign, get, authorize},
		{"changed admission", service, changed, authorize},
		{"changed version", service, get, wrong},
	} {
		t.Run(test.name, func(t *testing.T) {
			if out, err := test.owner.PrepareBearerIssuanceSource(test.get, target, test.request); !errors.Is(err, session.ErrUnauthenticated) || out != (session.BearerIssuanceSource{}) {
				t.Fatal("unbound admission prepared authorization", err)
			}
		})
	}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	request.Credential, err = session.NewCredential(session.CredentialBearer, token)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := observed.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	spec.Lookup, err = token.Digest(config.LookupKeys[0], string(spec.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	observed.Session, err = session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	get, err = service.Get(t.Context(), request)
	if err != nil || !get.Authenticated {
		t.Fatal(err)
	}
	if out, err := service.PrepareBearerIssuanceSource(get, target, authorize); !errors.Is(err, session.ErrUnauthenticated) || out != (session.BearerIssuanceSource{}) {
		t.Fatal("bearer source replaced required browser admission", err)
	}
}

func TestBearerAuthorizeRequestRejectsUnboundedOrChangedIntent(t *testing.T) {
	_, _, _, observed, _, _ := validationFixture(t)
	target, request := bearerAuthorizationRequest(t, observed.Session)
	if err := request.Validate(target); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*session.BearerAuthorizeRequest){
		func(r *session.BearerAuthorizeRequest) { r.SessionID = "" },
		func(r *session.BearerAuthorizeRequest) { r.SessionID = strings.Repeat("a", 129) },
		func(r *session.BearerAuthorizeRequest) { r.SessionVersion = 0 },
		func(r *session.BearerAuthorizeRequest) { r.Audience = "other" },
		func(r *session.BearerAuthorizeRequest) { r.Origin = "https://other.example" },
		func(r *session.BearerAuthorizeRequest) { r.Lifetime = 0 },
		func(r *session.BearerAuthorizeRequest) { r.Lifetime = time.Second - 1 },
		func(r *session.BearerAuthorizeRequest) { r.Lifetime = 15*time.Minute + 1 },
		func(r *session.BearerAuthorizeRequest) { r.Transport = session.BearerTransportResponseHeader },
		func(r *session.BearerAuthorizeRequest) { r.IdempotencyKey = session.BearerAuthorizeKey{} },
	} {
		bad := request
		mutate(&bad)
		if !errors.Is(bad.Validate(target), session.ErrInvalidInput) {
			t.Fatal("invalid or overridden authorization intent accepted")
		}
	}
	for _, key := range []string{strings.Repeat("a", 16), strings.Repeat("a", 128), "browser-retry-key-v1"} {
		valid := request
		valid.IdempotencyKey = bearerAuthorizeKey(t, key)
		if err := valid.Validate(target); err != nil {
			t.Fatal("bounded client retry key was narrowed to command identity", err)
		}
	}
	if _, err := identity.ParseCommandID(bearerRetryKeyMarker); err == nil {
		t.Fatal("fixture must exercise a client key distinct from command syntax")
	}
	for _, origin := range []string{"http://localhost", "https://app.example/", "https://app.example?", "https://app.example#", "https://user@app.example"} {
		if got, err := session.NewBearerIssuanceTarget(origin, target.Audience(), target.Transport()); !errors.Is(err, session.ErrInvalidInput) || got != (session.BearerIssuanceTarget{}) {
			t.Fatal("target accepted non-exact HTTPS origin", err)
		}
	}
}

func TestBearerAuthorizeKeyEnforcesOperationBoundsAndRootAlphabet(t *testing.T) {
	for _, raw := range []string{"", strings.Repeat("a", 15), strings.Repeat("a", 129), "invalid,comma-key", "invalid newline\nkey", "non_ascii_key_\u00e4\u00e4"} {
		if key, err := session.NewBearerAuthorizeKey([]byte(raw)); !errors.Is(err, session.ErrInvalidInput) || key != (session.BearerAuthorizeKey{}) {
			t.Fatal("malformed or out-of-operation-bounds retry key accepted", err)
		}
	}
}

func TestBearerIssuancePreparationDoesNotSelectOtherVerifiedMethodsOrContinuedPassword(t *testing.T) {
	for _, profile := range []string{"username", "impersonation", "continued-password"} {
		t.Run(profile, func(t *testing.T) {
			service, request, _, observed, _, _ := validationFixture(t)
			spec, err := observed.Session.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			if profile == "continued-password" {
				authority, bindingErr := spec.Authority.Bindings()
				if bindingErr != nil {
					t.Fatal(bindingErr)
				}
				observed.Session, err = session.ContinuePasswordSession(observed.Session, session.CredentialContinuationSpec{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", BeforeAuthorityVersion: authority.Credential.Version, BeforeCredentialVersion: spec.Authentication.CredentialVersion})
			} else {
				spec.Authentication.Proof.Method = profile
				observed.Session, err = session.NewSession(spec)
			}
			if err != nil {
				t.Fatal("profile fixture is structurally invalid", err)
			}
			spec, err = observed.Session.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			observed.Current = spec.Authority
			target, authorize := bearerAuthorizationRequest(t, observed.Session)
			get, err := service.Get(t.Context(), request)
			if err != nil || !get.Authenticated {
				t.Fatal("profile should still be independently usable by its ordinary owner", err)
			}
			if got, err := service.PrepareBearerIssuanceSource(get, target, authorize); !errors.Is(err, session.ErrUnauthenticated) || got != (session.BearerIssuanceSource{}) {
				t.Fatal("unselected profile acquired bearer preparation", err)
			}
		})
	}
}

func TestBearerContinuationCustodyIsBoundedRedactedAndRevealOnce(t *testing.T) {
	wire := strings.Repeat("continuation-secret-", 3)
	continuation, err := session.ParseBearerContinuation(wire)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", strings.Repeat("a", 31), strings.Repeat("a", 4097), strings.Repeat("a", 32) + "\n"} {
		if got, err := session.ParseBearerContinuation(bad); !errors.Is(err, session.ErrInvalidInput) || got != (session.BearerContinuation{}) {
			t.Fatal("unbounded/malformed continuation retained", err)
		}
	}
	var successes atomic.Int32
	var calls sync.WaitGroup
	for range 8 {
		copy := continuation
		calls.Go(func() {
			got, err := copy.Reveal()
			if err == nil && got == wire {
				successes.Add(1)
			} else if !errors.Is(err, session.ErrTokenAlreadyRevealed) || got != "" {
				t.Error("continuation copy leaked or returned wrong custody result", err)
			}
		})
	}
	calls.Wait()
	if successes.Load() != 1 {
		t.Fatal("copies did not share one delivery")
	}
	request := session.BearerIssueRequest{Continuation: continuation, Origin: "https://app.example"}
	if err := request.Validate(); err != nil {
		t.Fatal("structural validation consumed the continuation", err)
	}
	for _, value := range []any{continuation, request, session.BearerAuthorizeResult{Continuation: continuation, ExpiresAt: time.Now()}, session.BearerIssueResult{}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			if strings.Contains(fmt.Sprintf(verb, value), "continuation-secret") {
				t.Fatal("formatting disclosed secret")
			}
		}
		if _, err := json.Marshal(value); !errors.Is(err, session.ErrSecretSerialization) {
			t.Fatal("automatic serialization was not refused", err)
		}
	}
	if got, err := (session.BearerContinuation{}).Reveal(); !errors.Is(err, session.ErrInvalidInput) || got != "" {
		t.Fatal("zero continuation was usable", err)
	}
	if err := (session.BearerIssueRequest{}).Validate(); !errors.Is(err, session.ErrInvalidInput) {
		t.Fatal("empty issuance request accepted", err)
	}
}

func TestBearerContinuationCustodyHasNoDirectPrintableSecretStorage(t *testing.T) {
	stateField, exists := reflect.TypeFor[session.BearerContinuation]().FieldByName("state")
	if !exists || stateField.Type.Kind() != reflect.Pointer {
		t.Fatal("continuation must retain shared opaque custody")
	}
	stateType := stateField.Type.Elem()
	for i := range stateType.NumField() {
		field := stateType.Field(i)
		kind := field.Type.Kind()
		if kind == reflect.String || ((kind == reflect.Slice || kind == reflect.Array) && field.Type.Elem().Kind() == reflect.Uint8) {
			t.Fatal("continuation state must not directly retain printable secret bytes")
		}
	}
}

func TestBearerContinuationEnvelopesRedactOrdinaryApplicationDiagnostics(t *testing.T) {
	const marker = "synthetic_continuation_marker_for_diagnostics"
	continuation, err := session.ParseBearerContinuation(marker)
	if err != nil {
		t.Fatal(err)
	}
	request := session.BearerIssueRequest{Continuation: continuation, Origin: "https://app.example"}
	authorized := session.BearerAuthorizeResult{Continuation: continuation, ExpiresAt: time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)}
	key := bearerAuthorizeKey(t, bearerRetryKeyMarker)
	keyed := session.BearerAuthorizeRequest{IdempotencyKey: key}
	for _, value := range []any{
		struct{ continuation session.BearerContinuation }{continuation},
		&struct{ continuation session.BearerContinuation }{continuation},
		struct{ continuations []session.BearerContinuation }{[]session.BearerContinuation{continuation}},
		struct{ request session.BearerIssueRequest }{request},
		struct{ authorized session.BearerAuthorizeResult }{authorized},
		struct {
			keyed session.BearerAuthorizeRequest
		}{keyed},
		session.BearerIssueResult{},
	} {
		for _, verb := range []string{"%v", "%+v", "%#v"} {
			formatted := fmt.Sprintf(verb, value)
			if strings.Contains(formatted, marker) || strings.Contains(formatted, bearerRetryKeyMarker) {
				t.Fatal("ordinary application diagnostic exposed continuation bytes")
			}
		}
	}
}

func TestBearerIssueTokenRetainsOnlyOriginalRevealPermission(t *testing.T) {
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	bearer, err := session.NewBearerIssueToken(token)
	if err != nil {
		t.Fatal(err)
	}
	copy := bearer
	wire, err := copy.Reveal()
	if err != nil || len(wire) < 43 || len(wire) > 86 {
		t.Fatal("bearer adapter did not delegate original bounded reveal", err)
	}
	if wire, err := token.Reveal(); !errors.Is(err, session.ErrTokenAlreadyRevealed) || wire != "" {
		t.Fatal("adapter replaced original token custody", err)
	}
	if wire, err := bearer.Reveal(); !errors.Is(err, session.ErrTokenAlreadyRevealed) || wire != "" {
		t.Fatal("adapter copy created another delivery permission", err)
	}
	if _, err := session.NewBearerIssueToken(session.Token{}); !errors.Is(err, session.ErrInvalidToken) {
		t.Fatal("adapter accepted absent original token", err)
	}
	if wire, err := (session.BearerIssueToken{}).Reveal(); !errors.Is(err, session.ErrInvalidToken) || wire != "" {
		t.Fatal("zero bearer adapter was usable", err)
	}
	stateField, exists := reflect.TypeFor[session.BearerIssueToken]().FieldByName("state")
	if !exists || stateField.Type.Kind() != reflect.Pointer {
		t.Fatal("bearer adapter must retain opaque shared custody")
	}
	stateType := stateField.Type.Elem()
	for i := range stateType.NumField() {
		kind := stateType.Field(i).Type.Kind()
		if kind != reflect.Func {
			t.Fatal("bearer adapter must borrow original token only through opaque closure custody")
		}
	}
	result := session.BearerIssueResult{Bearer: bearer, ExpiresAt: time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC), NoStore: true, Transport: session.BearerTransportBody}
	for _, value := range []any{bearer, result, struct{ issued session.BearerIssueResult }{result}} {
		for _, verb := range []string{"%v", "%+v", "%#v"} {
			if strings.Contains(fmt.Sprintf(verb, value), wire) {
				t.Fatal("ordinary diagnostic exposed original bearer")
			}
		}
	}
	for _, value := range []any{bearer, result} {
		if _, err := json.Marshal(value); !errors.Is(err, session.ErrSecretSerialization) {
			t.Fatal("bearer custody allowed implicit serialization", err)
		}
	}
}
