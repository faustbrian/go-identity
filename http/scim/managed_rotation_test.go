package scimhttp_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	authorization "github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	scimhttp "github.com/faustbrian/go-identity/http/scim"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
)

var _ scimhttp.ManagedConnectionCookieRotator = (*scimpostgres.ManagedConnectionCookieRotator)(nil)

const managedRotationPath = "/v1/scim/connection-rotate"
const managedRotationBody = `{"connectionID":"` + managedConnection + `","expectedVersion":7}`
const managedRotationCookie = "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDQ"
const managedRotationCSRF = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

type managedRotationOwner struct {
	rate    func(context.Context, organization.Authentication, session.CSRFToken) (identity.UserID, error)
	prepare func(context.Context, scimpostgres.ConnectionRotatePreparationRequest, session.CSRFToken) (identity.Command, error)
	rotate  func(context.Context, scimpostgres.ConnectionRotateRequest, session.CSRFToken) (scimpostgres.ConnectionRotateResult, error)
}

func (o *managedRotationOwner) ConnectionRotateCookieRateActor(ctx context.Context, auth organization.Authentication, token session.CSRFToken) (identity.UserID, error) {
	return o.rate(ctx, auth, token)
}

func (o *managedRotationOwner) PrepareConnectionRotateCookie(ctx context.Context, request scimpostgres.ConnectionRotatePreparationRequest, token session.CSRFToken) (identity.Command, error) {
	return o.prepare(ctx, request, token)
}

func (o *managedRotationOwner) ConnectionRotateCookie(ctx context.Context, request scimpostgres.ConnectionRotateRequest, token session.CSRFToken) (scimpostgres.ConnectionRotateResult, error) {
	return o.rotate(ctx, request, token)
}

type managedRotationFixture struct {
	base          *managedCreateFixture
	config        scimhttp.ManagedRotationConfig
	owner         *managedRotationOwner
	command       identity.Command
	result        scimpostgres.ConnectionRotateResult
	rateCalls     int
	preparations  []scimpostgres.ConnectionRotatePreparationRequest
	requests      []scimpostgres.ConnectionRotateRequest
	rateError     error
	prepareError  error
	nativeError   error
	afterPrepare  func()
	afterRotation func()
}

func newManagedRotationFixture(t *testing.T) *managedRotationFixture {
	t.Helper()
	f := &managedRotationFixture{base: newManagedCreateFixture(t), owner: &managedRotationOwner{}}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-rotation_session", SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewCSRFKey(1, []byte(strings.Repeat("s", 32)))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseCSRFToken(managedRotationCSRF)
	if err != nil {
		t.Fatal(err)
	}
	binding := session.CSRFBinding{TenantID: managedTenant, SessionID: "rotation-session", SessionVersion: 1}
	state, err := token.Digest(key, binding)
	if err != nil {
		t.Fatal(err)
	}
	checkCustody := func(ctx context.Context, auth organization.Authentication, original session.CSRFToken) error {
		t.Helper()
		deadline, ok := ctx.Deadline()
		if !ok || ctx.Err() != nil || time.Until(deadline) > time.Second {
			t.Fatal("native rotation did not receive the live bounded request context")
		}
		if auth.TenantID != managedTenant || auth.Bearer.Token() != managedRotationCookie {
			t.Fatal("native rotation lost the exact original tenant or cookie credential")
		}
		if state.Check(binding, original, key) != nil {
			return identity.ForbiddenError{}
		}
		return nil
	}
	f.owner.rate = func(ctx context.Context, auth organization.Authentication, original session.CSRFToken) (identity.UserID, error) {
		f.rateCalls++
		if len(f.base.backend.requests) != len(f.preparations) || len(f.preparations) != len(f.requests) {
			t.Fatal("current cookie actor was resolved after quota or original preparation")
		}
		if err := checkCustody(ctx, auth, original); err != nil {
			return "", err
		}
		return managedActor, f.rateError
	}
	f.owner.prepare = func(ctx context.Context, request scimpostgres.ConnectionRotatePreparationRequest, original session.CSRFToken) (identity.Command, error) {
		if f.rateCalls != len(f.preparations)+1 || len(f.base.backend.requests) != len(f.preparations)+1 {
			t.Fatal("original rotation preparation escaped the current actor and fresh shared quota")
		}
		if err := checkCustody(ctx, request.Authentication, original); err != nil {
			t.Fatal("original preparation lost the native synchronizer")
		}
		f.preparations = append(f.preparations, request)
		if f.afterPrepare != nil {
			f.afterPrepare()
		}
		return f.command, f.prepareError
	}
	f.owner.rotate = func(ctx context.Context, request scimpostgres.ConnectionRotateRequest, original session.CSRFToken) (scimpostgres.ConnectionRotateResult, error) {
		if len(f.preparations) != len(f.requests)+1 || len(f.base.backend.requests) != len(f.preparations) {
			t.Fatal("rotation ran before original preparation or fresh secret quota")
		}
		if err := checkCustody(ctx, request.Authentication, original); err != nil {
			t.Fatal("native rotation lost the original synchronizer")
		}
		if request.Command != f.command || request.Command == (identity.Command{}) {
			t.Fatal("transport replaced the opaque original prepared command")
		}
		f.requests = append(f.requests, request)
		if f.afterRotation != nil {
			f.afterRotation()
		}
		return f.result, f.nativeError
	}
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	operation := identity.FeatureOperation{Owner: "scim", OperationID: "scim.transport-test.rotate", SchemaID: "transport-test-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	f.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{
		Operation: operation,
		Binding: identity.CommandBinding{CommandID: commandID, TenantID: managedTenant, UserID: managedActor,
			ActorID: managedActor, ActorKind: authorization.SubjectUser, OperationID: operation.OperationID,
			SchemaID: operation.SchemaID, SchemaVersion: operation.SchemaVersion, PolicyID: "transport-test",
			PolicyVersion: 1, CorrelationID: string(commandID), RecordID: managedConnection},
	})
	if err != nil {
		t.Fatal(err)
	}
	record := f.base.base.owner.record
	f.result.Connection, err = scim.NewConnectionRecord(record.Scope(), record.Mappings(), record.DeprovisionPolicy(), 8)
	if err != nil {
		t.Fatal(err)
	}
	f.result.PreviousCredentialID = "AAAAAAAAAAAAAAAAAAAABg"
	f.result.PreviousBearerDisposition = scimpostgres.PreviousBearerRevoked
	f.result.Bearer = authentication.NewBearerCredential("scim1." + managedConnection + "." + managedTokenRevokeToken + "." + base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("r", 32))))
	secretRate, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{
		Shared: f.base.backend, Namespace: "managed-rotation-test", Key: [32]byte{0x71},
		Now: f.base.config.Now, MaximumDuration: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = secretRate.Close() })
	f.config = scimhttp.ManagedRotationConfig{Network: f.base.config.Network, Cookie: cookie,
		TrustedOrigins: []identityhttp.Origin{"https://tenant.example"}, Rotator: f.owner,
		SecretRate: secretRate, MaximumDuration: time.Second}
	return f
}

func (f *managedRotationFixture) handler(t *testing.T) http.Handler {
	t.Helper()
	feature, err := scimhttp.NewManagedRotationFeature(f.config)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func (f *managedRotationFixture) request(body string) *http.Request {
	r := f.base.request(body)
	r.URL.Path, r.RequestURI = managedRotationPath, managedRotationPath
	r.Header.Del("Authorization")
	r.Header.Del("Idempotency-Key")
	r.Header.Set("Origin", "https://tenant.example")
	r.Header.Set("X-CSRF-Token", managedRotationCSRF)
	r.AddCookie(&http.Cookie{Name: "__Host-rotation_session", Value: managedRotationCookie})
	return r
}

func TestManagedRotationPreservesCookieQuotaAndOriginalCommand(t *testing.T) {
	f := newManagedRotationFixture(t)
	handler := f.handler(t)
	wantConnection := `{"tenantID":"` + managedTenant + `","organizationID":"` + managedOrganization + `","providerID":"managed-provider","connectionID":"` + managedConnection + `","mappings":[{"source":"userName","target":"scim_user_name","writable":true}],"deprovisionPolicy":"remove-membership","version":8}`
	for attempt := 0; attempt < 2; attempt++ {
		w := managedServe(handler, f.request(managedRotationBody))
		var fields map[string]json.RawMessage
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &fields) != nil ||
			string(fields["connection"]) != wantConnection || string(fields["previousBearerDisposition"]) != `"revoked"` ||
			w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" ||
			w.Header().Get("Set-Cookie") != "" || w.Header().Get("WWW-Authenticate") != "" {
			t.Fatal("confirmed rotation did not return only the exact redacted successor and disposition")
		}
		if attempt == 0 {
			bearer, _ := json.Marshal(f.result.Bearer.Token())
			if len(fields) != 4 || string(fields["bearer"]) != string(bearer) || string(fields["tokenID"]) != `"`+managedTokenRevokeToken+`"` {
				t.Fatal("newly committed rotation lost its invocation-local bearer and nonsecret token ID pair")
			}
		} else if len(fields) != 2 || fields["bearer"] != nil || fields["tokenID"] != nil {
			t.Fatal("metadata-only native retry acquired a bearer or token ID")
		}
		f.result.Bearer = authentication.BearerCredential{}
	}
	if f.rateCalls != 2 || len(f.base.backend.requests) != 2 || len(f.preparations) != 2 || len(f.requests) != 2 {
		t.Fatal("each attempt must resolve its current actor, charge fresh quota, and reach the original native custodian")
	}
	first, second := f.base.backend.requests[0], f.base.backend.requests[1]
	if first.CommandID == "" || first.CommandID == second.CommandID || len(first.Requests) != 2 || len(second.Requests) != 2 {
		t.Fatal("rotation retry reused quota admission or acquired a challenge dimension")
	}
	for i, bucket := range first.Requests {
		if bucket.Policy.Capacity() != 10 || bucket.Policy.Period() != 10*time.Minute || bucket.Cost != 1 || bucket.Key != second.Requests[i].Key {
			t.Fatal("rotation failed to use the unchanged shared IP and tenant/actor secret budgets")
		}
	}
	for i, request := range f.requests {
		prepared := f.preparations[i]
		if request.Authentication.TenantID != managedTenant || request.Authentication.Bearer.Token() != managedRotationCookie ||
			request.ConnectionID != managedConnection || request.ExpectedVersion != 7 || request.Command != f.command ||
			prepared.Authentication.TenantID != request.Authentication.TenantID || prepared.Authentication.Bearer.Token() != request.Authentication.Bearer.Token() ||
			prepared.ConnectionID != request.ConnectionID || prepared.ExpectedVersion != request.ExpectedVersion {
			t.Fatal("transport changed original cookie-bound target, version, or prepared command")
		}
	}
}

func TestManagedRotationRejectsForbiddenChannelsBeforeEffects(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*http.Request)
		status int
	}{
		{"missing cookie", func(r *http.Request) { r.Header.Del("Cookie") }, http.StatusUnauthorized},
		{"missing origin despite referer", func(r *http.Request) { r.Header.Del("Origin"); r.Header.Set("Referer", "https://tenant.example/page") }, http.StatusForbidden},
		{"other origin", func(r *http.Request) { r.Header.Set("Origin", "https://other.example") }, http.StatusForbidden},
		{"missing synchronizer", func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, http.StatusForbidden},
		{"wrong stored synchronizer", func(r *http.Request) { r.Header.Set("X-CSRF-Token", "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA") }, http.StatusForbidden},
		{"authorization", func(r *http.Request) { r.Header.Set("Authorization", "Bearer ignored-alternate") }, http.StatusBadRequest},
		{"query", func(r *http.Request) { r.URL.RawQuery = "expectedVersion=7"; r.RequestURI = r.URL.RequestURI() }, http.StatusBadRequest},
		{"client key", func(r *http.Request) { r.Header.Set("Idempotency-Key", "forbidden-original-key") }, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newManagedRotationFixture(t)
			r := f.request(managedRotationBody)
			tc.change(r)
			w := managedServe(f.handler(t), r)
			if w.Code != tc.status || len(f.base.backend.requests) != 0 || len(f.preparations) != 0 || len(f.requests) != 0 ||
				w.Header().Get("WWW-Authenticate") != "" || strings.Contains(w.Body.String(), `"bearer"`) || strings.Contains(w.Body.String(), `"tokenID"`) {
				t.Fatalf("forbidden rotation channel reached quota/preparation or exposed a fallback: status %d want %d", w.Code, tc.status)
			}
		})
	}
}

func TestManagedRotationRejectsQuotaAndUnconfirmedNativeResults(t *testing.T) {
	for _, mode := range []string{"limited", "unavailable", "unknown", "actor-forbidden", "prepare-unknown", "empty-command", "native-unknown", "wrong-scope", "wrong-version", "invalid-disposition", "invalid-bearer", "canceled-before", "canceled-after-prepare", "canceled-after-rotation"} {
		t.Run(mode, func(t *testing.T) {
			f := newManagedRotationFixture(t)
			r := f.request(managedRotationBody)
			wantStatus := http.StatusServiceUnavailable
			switch mode {
			case "limited", "unavailable", "unknown":
				f.base.backend.mode = mode
				if mode == "limited" {
					wantStatus = http.StatusTooManyRequests
				}
			case "actor-forbidden":
				f.rateError, wantStatus = identity.ForbiddenError{}, http.StatusForbidden
			case "prepare-unknown":
				f.prepareError = identity.UnknownCommitError{}
			case "empty-command":
				f.command = identity.Command{}
			case "native-unknown":
				f.nativeError = identity.UnknownCommitError{}
			case "wrong-scope", "wrong-version":
				record := f.result.Connection
				scope, version := record.Scope(), record.Version()
				if mode == "wrong-scope" {
					scope.TenantID = "AAAAAAAAAAAAAAAAAAAABw"
				} else {
					version = 7
				}
				var err error
				f.result.Connection, err = scim.NewConnectionRecord(scope, record.Mappings(), record.DeprovisionPolicy(), version)
				if err != nil {
					t.Fatal(err)
				}
			case "invalid-disposition":
				f.result.PreviousBearerDisposition = 0
			case "invalid-bearer":
				f.result.Bearer = authentication.NewBearerCredential("invalid-synthetic-scim-format")
			case "canceled-before", "canceled-after-prepare", "canceled-after-rotation":
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				r = r.WithContext(ctx)
				if mode == "canceled-before" {
					cancel()
				} else if mode == "canceled-after-prepare" {
					f.afterPrepare = cancel
				} else {
					f.afterRotation = cancel
				}
			}
			w := managedServe(f.handler(t), r)
			if w.Code != wantStatus || strings.Contains(w.Body.String(), `"connection"`) || strings.Contains(w.Body.String(), `"bearer"`) ||
				strings.Contains(w.Body.String(), `"tokenID"`) || strings.Contains(w.Body.String(), `"previousBearerDisposition"`) {
				t.Fatalf("unconfirmed rotation exposed success: status %d want %d", w.Code, wantStatus)
			}
			if mode == "limited" && w.Header().Get("Retry-After") != "2" {
				t.Fatal("shared secret rejection lost its rounded retry delay")
			}
			if mode == "limited" || mode == "unavailable" || mode == "unknown" || mode == "actor-forbidden" || mode == "canceled-before" {
				if len(f.preparations) != 0 || len(f.requests) != 0 {
					t.Fatal("denied or unavailable admission reserved original domain work")
				}
			}
			if mode == "prepare-unknown" || mode == "empty-command" || mode == "canceled-after-prepare" {
				if len(f.requests) != 0 {
					t.Fatal("unconfirmed original preparation reached rotation")
				}
			}
		})
	}
}

func FuzzManagedRotationClosedJSON(f *testing.F) {
	for selector := uint8(0); selector < 8; selector++ {
		f.Add(selector, "seed")
	}
	f.Fuzz(func(t *testing.T, selector uint8, value string) {
		if len(value) > 256 {
			return
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		body := managedRotationBody
		wantStatus := http.StatusBadRequest
		switch selector % 8 {
		case 0:
			wantStatus = http.StatusOK
		case 1:
			body = strings.Replace(body, `"connectionID":`, `"ConnectionID":`, 1)
		case 2:
			body = strings.Replace(body, `"connectionID":`, `"unknown":`+string(encoded)+`,"connectionID":`, 1)
		case 3:
			body = strings.Replace(body, `"expectedVersion":7`, `"expectedVersion":`+string(encoded), 1)
		case 4:
			body = strings.Replace(body, `"connectionID":`, `"connectionID":`+string(encoded)+`,"connectionID":`, 1)
		case 5:
			body = strings.Replace(body, `"expectedVersion":7`, `"expectedVersion":0`, 1)
		case 6:
			body += `{}`
		case 7:
			body = strings.Replace(body, `"expectedVersion":`, `"idempotencyKey":`+string(encoded)+`,"expectedVersion":`, 1)
		}
		fixture := newManagedRotationFixture(t)
		w := managedServe(fixture.handler(t), fixture.request(body))
		if w.Code != wantStatus {
			t.Fatalf("closed rotation JSON status %d want %d", w.Code, wantStatus)
		}
		if wantStatus == http.StatusOK {
			if fixture.rateCalls != 1 || len(fixture.base.backend.requests) != 1 || len(fixture.preparations) != 1 || len(fixture.requests) != 1 {
				t.Fatal("exact closed rotation JSON missed its single admitted native execution")
			}
		} else if fixture.rateCalls != 0 || len(fixture.base.backend.requests) != 0 || len(fixture.preparations) != 0 || len(fixture.requests) != 0 {
			t.Fatal("malformed rotation JSON reached native actor, quota, preparation, or mutation")
		}
	})
}
