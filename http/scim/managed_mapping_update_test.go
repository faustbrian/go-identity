package scimhttp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	scimhttp "github.com/faustbrian/go-identity/http/scim"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
)

var _ scimhttp.ManagedConnectionCookieUpdater = (*scimpostgres.ManagedConnectionCookieUpdater)(nil)

const managedMappingUpdatePath = "/v1/scim/connection-update"
const managedMappingUpdateBody = `{"organizationID":"` + managedOrganization + `","providerID":"managed-provider","connectionID":"` + managedConnection + `","expectedVersion":7,"deprovisionPolicy":"remove-membership","mappings":[{"source":"userName","target":"scim_user_name","writable":true}]}`
const managedMappingUpdateCookie = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA"
const managedMappingUpdateCSRF = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

// This double observes the transport port only. Native transactional authority
// and durable keyed retries belong to the separate real-owner integration proof.
type managedMappingUpdateOwner struct {
	rate   func(context.Context, organization.Authentication, session.CSRFToken) (identity.UserID, error)
	update func(context.Context, scimpostgres.ConnectionUpdateRequest, session.CSRFToken) (scimpostgres.ConnectionUpdateResult, error)
}

func (o *managedMappingUpdateOwner) ConnectionUpdateCookieRateActor(ctx context.Context, auth organization.Authentication, token session.CSRFToken) (identity.UserID, error) {
	return o.rate(ctx, auth, token)
}

func (o *managedMappingUpdateOwner) ConnectionUpdateCookie(ctx context.Context, request scimpostgres.ConnectionUpdateRequest, token session.CSRFToken) (scimpostgres.ConnectionUpdateResult, error) {
	return o.update(ctx, request, token)
}

var _ scimhttp.ManagedConnectionCookieUpdater = (*managedMappingUpdateOwner)(nil)

type managedMappingUpdateFixture struct {
	base        *managedCreateFixture
	config      scimhttp.ManagedMappingUpdateConfig
	owner       *managedMappingUpdateOwner
	rateCalls   int
	requests    []scimpostgres.ConnectionUpdateRequest
	result      scimpostgres.ConnectionUpdateResult
	nativeError error
}

func newManagedMappingUpdateFixture(t *testing.T) *managedMappingUpdateFixture {
	t.Helper()
	f := &managedMappingUpdateFixture{base: newManagedCreateFixture(t), owner: &managedMappingUpdateOwner{}}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-mapping_session", SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewCSRFKey(1, []byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	binding := session.CSRFBinding{TenantID: managedTenant, SessionID: "mapping-session", SessionVersion: 1}
	originalToken, err := session.ParseCSRFToken(managedMappingUpdateCSRF)
	if err != nil {
		t.Fatal(err)
	}
	state, err := originalToken.Digest(key, binding)
	if err != nil {
		t.Fatal(err)
	}
	checkCustody := func(ctx context.Context, auth organization.Authentication, token session.CSRFToken) error {
		t.Helper()
		deadline, ok := ctx.Deadline()
		if !ok || ctx.Err() != nil || time.Until(deadline) > time.Second {
			t.Fatal("native mapping owner did not receive the live bounded request context")
		}
		if auth.TenantID != managedTenant || auth.Bearer.Token() != managedMappingUpdateCookie {
			t.Fatal("native mapping owner lost the original tenant or current cookie")
		}
		if state.Check(binding, token, key) != nil {
			return identity.ForbiddenError{}
		}
		return nil
	}
	f.owner.rate = func(ctx context.Context, auth organization.Authentication, token session.CSRFToken) (identity.UserID, error) {
		f.rateCalls++
		if len(f.base.backend.requests) != 0 || len(f.requests) != 0 {
			t.Fatal("cookie rate actor was resolved after quota admission or mutation")
		}
		if err := checkCustody(ctx, auth, token); err != nil {
			return "", err
		}
		return managedActor, nil
	}
	f.owner.update = func(ctx context.Context, request scimpostgres.ConnectionUpdateRequest, token session.CSRFToken) (scimpostgres.ConnectionUpdateResult, error) {
		if f.rateCalls != 1 || len(f.base.backend.requests) != 1 {
			t.Fatal("native mapping mutation escaped current cookie actor and shared quota admission")
		}
		if err := checkCustody(ctx, request.Authentication, token); err != nil {
			t.Fatal("native mapping mutation did not receive the original synchronizer")
		}
		f.requests = append(f.requests, request)
		return f.result, f.nativeError
	}
	record := f.base.base.owner.record
	f.result.Connection, err = scim.NewConnectionRecord(record.Scope(), record.Mappings(), scim.RemoveMembership, 8)
	if err != nil {
		t.Fatal(err)
	}
	f.config = scimhttp.ManagedMappingUpdateConfig{Network: f.base.config.Network, Cookie: cookie, TrustedOrigins: []identityhttp.Origin{"https://tenant.example"}, Updater: f.owner, AdminRate: f.base.config.AdminRate, Limits: scim.DefaultLimits(), MaximumDuration: time.Second}
	return f
}

func (f *managedMappingUpdateFixture) handler(t *testing.T, middleware []identityhttp.MiddlewareDescriptor) http.Handler {
	t.Helper()
	feature, err := scimhttp.NewManagedMappingUpdateFeatureWithMiddleware(f.config, middleware)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func (f *managedMappingUpdateFixture) request(body string) *http.Request {
	r := f.base.request(body)
	r.URL.Path, r.RequestURI = managedMappingUpdatePath, managedMappingUpdatePath
	r.Header.Del("Authorization")
	r.Header.Set("Origin", "https://tenant.example")
	r.Header.Set("Idempotency-Key", "original-mapping-update")
	r.Header.Set("X-CSRF-Token", managedMappingUpdateCSRF)
	r.AddCookie(&http.Cookie{Name: "__Host-mapping_session", Value: managedMappingUpdateCookie})
	return r
}

func TestManagedMappingUpdateDoesNotAdvertiseBearerOnMissingCookie(t *testing.T) {
	f := newManagedMappingUpdateFixture(t)
	r := f.request(managedMappingUpdateBody)
	r.Header.Del("Cookie")
	w := managedServe(f.handler(t, nil), r)
	if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") != "" ||
		f.rateCalls != 0 || len(f.base.backend.requests) != 0 || len(f.requests) != 0 {
		t.Fatal("missing cookie advertised a fallback or reached protected admission")
	}
}

func TestManagedMappingUpdatePreservesNativeCustodyAndClosedProjection(t *testing.T) {
	for _, mode := range []string{"success", "invalid-csrf", "unknown-native", "wrong-scope", "wrong-version"} {
		t.Run(mode, func(t *testing.T) {
			f := newManagedMappingUpdateFixture(t)
			r := f.request(managedMappingUpdateBody)
			wantStatus := http.StatusOK
			switch mode {
			case "invalid-csrf":
				r.Header.Set("X-CSRF-Token", "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA")
				wantStatus = http.StatusForbidden
			case "unknown-native":
				f.nativeError = identity.UnknownCommitError{}
				wantStatus = http.StatusServiceUnavailable
			case "wrong-scope", "wrong-version":
				record := f.result.Connection
				scope, version := record.Scope(), record.Version()
				if mode == "wrong-scope" {
					scope.OrganizationID = managedActor
				} else {
					version = 7
				}
				var err error
				f.result.Connection, err = scim.NewConnectionRecord(scope, record.Mappings(), record.DeprovisionPolicy(), version)
				if err != nil {
					t.Fatal(err)
				}
				wantStatus = http.StatusServiceUnavailable
			}
			middleware := []identityhttp.MiddlewareDescriptor{{Owner: "scim", Middleware: identityhttp.Middleware{
				Name: "detached-mapping-metadata", Phase: identityhttp.MiddlewareBeforeAuth, Order: 1,
				Handler: func(next http.Handler) http.Handler {
					return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						r.Header.Set("Cookie", "__Host-mapping_session=replaced-cookie")
						r.Header.Set("Idempotency-Key", "replaced-key")
						r.Header.Set("X-CSRF-Token", "replaced-token")
						next.ServeHTTP(w, r)
					})
				},
			}}}
			w := managedServe(f.handler(t, middleware), r)
			if w.Code != wantStatus || f.rateCalls != 1 {
				t.Fatalf("native cookie mapping result: status %d want %d, rate actor calls %d", w.Code, wantStatus, f.rateCalls)
			}
			if mode == "invalid-csrf" {
				if len(f.base.backend.requests) != 0 || len(f.requests) != 0 {
					t.Fatal("invalid synchronizer consumed quota or reached native mutation")
				}
				return
			}
			if len(f.requests) != 1 || len(f.base.backend.requests) != 1 {
				t.Fatal("mapping update did not reach exactly one shared admission and native mutation")
			}
			request := f.requests[0]
			key, err := identity.NewIdempotencyKey([]byte("original-mapping-update"))
			if err != nil {
				t.Fatal(err)
			}
			wantKey, _ := key.Digest([32]byte{8})
			gotKey, err := request.IdempotencyKey.Digest([32]byte{8})
			entries := request.Mappings.Entries()
			if err != nil || gotKey != wantKey || request.OrganizationID != managedOrganization || request.ProviderID != "managed-provider" || request.ConnectionID != managedConnection || request.ExpectedVersion != 7 || request.DeprovisionPolicy != scim.RemoveMembership || len(entries) != 1 || entries[0].Source.String() != "userName" || entries[0].Target != "scim_user_name" || !entries[0].Writable {
				t.Fatal("transport replaced the original native keyed mapping intent")
			}
			if wantStatus != http.StatusOK {
				if w.Body.String() != `{"error":"unavailable"}` {
					t.Fatal("uncertain or mismatched native result disclosed success data")
				}
				return
			}
			wantBody := `{"connection":{"tenantID":"` + managedTenant + `","organizationID":"` + managedOrganization + `","providerID":"managed-provider","connectionID":"` + managedConnection + `","mappings":[{"source":"userName","target":"scim_user_name","writable":true}],"deprovisionPolicy":"remove-membership","version":8}}`
			if w.Body.String() != wantBody || w.Header().Get("Set-Cookie") != "" || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatal("confirmed successor did not produce only the scoped redacted version-plus-one projection")
			}
		})
	}
}

func FuzzManagedMappingUpdateClosedJSON(f *testing.F) {
	for selector := uint8(0); selector < 9; selector++ {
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
		body := managedMappingUpdateBody
		wantStatus := http.StatusBadRequest
		switch selector % 9 {
		case 0:
			wantStatus = http.StatusOK
		case 1:
			body = strings.Replace(body, `"organizationID":`, `"OrganizationID":`, 1)
		case 2:
			body = strings.Replace(body, `"providerID":`, `"unknown":`+string(encoded)+`,"providerID":`, 1)
		case 3:
			body = strings.Replace(body, `"writable":true`, `"writable":true,"unknown":`+string(encoded), 1)
		case 4:
			body = strings.Replace(body, `"expectedVersion":7`, `"expectedVersion":`+string(encoded), 1)
		case 5:
			body = strings.Replace(body, `"connectionID":`, `"connectionID":`+string(encoded)+`,"connectionID":`, 1)
		case 6:
			body = strings.Replace(body, `"writable":true`, `"Writable":true`, 1)
		case 7:
			body += `{}`
		}
		fixture := newManagedMappingUpdateFixture(t)
		request := fixture.request(body)
		if selector%9 == 8 {
			request.Header.Add("Idempotency-Key", value)
		}
		w := managedServe(fixture.handler(t, nil), request)
		if w.Code != wantStatus {
			t.Fatalf("closed mapping JSON status %d want %d", w.Code, wantStatus)
		}
		if wantStatus == http.StatusOK {
			if len(fixture.requests) != 1 || len(fixture.base.backend.requests) != 1 {
				t.Fatal("accepted exact mapping body missed its single native mutation")
			}
		} else if fixture.rateCalls != 0 || len(fixture.requests) != 0 || len(fixture.base.backend.requests) != 0 {
			t.Fatal("malformed mapping JSON or duplicate key header reached native admission or mutation")
		}
	})
}
