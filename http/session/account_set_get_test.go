package sessionhttp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

type accountSetGetFixture struct {
	*fixture
	scope           session.SessionSetScope
	container       sessionhttp.AccountSetBrowserCookie
	marker          http.Cookie
	set             session.SessionSet
	expiresAt       time.Time
	now             time.Time
	siblingWire     string
	containerReads  int
	projectionReads int
	lastLookup      session.SessionLookup
	afterPrimary    func()
}

func newAccountSetGetFixture(t *testing.T) *accountSetGetFixture {
	t.Helper()
	f := &accountSetGetFixture{fixture: newFixture(t, session.CredentialCookie)}
	f.now = f.config.Now()
	f.expiresAt = f.now.Add(time.Minute)
	f.config.Now = func() time.Time { return f.now }
	f.scope = session.SessionSetScope{TenantID: "tenant-a", Origin: "https://tenant.example", Audience: "identity-service"}
	var err error
	f.container, err = accountSetBrowserCodec(t).New(f.scope)
	if err != nil {
		t.Fatal(err)
	}
	f.marker, err = f.container.Cookie()
	if err != nil {
		t.Fatal(err)
	}
	f.scope.ContainerID = f.container.ContainerID
	f.set, err = session.NewSessionSet(session.SessionSetSpec{
		ContainerID: f.scope.ContainerID, TenantID: f.scope.TenantID, Origin: f.scope.Origin, Audience: f.scope.Audience,
		Version: 2, ActiveSessionID: "session-a", Members: []session.SessionSetMember{
			{SessionID: "sibling-session", FamilyID: "sibling-family", UserID: "sibling-user", Slot: 1},
			{SessionID: "session-a", FamilyID: "family-a", UserID: "user-a", Slot: 2},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	siblingToken, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	f.siblingWire, err = siblingToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	siblingDigest, err := siblingToken.Digest(key, string(f.scope.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	selectedSpec, err := f.observation.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	siblingSpec := selectedSpec
	siblingSpec.SessionID, siblingSpec.FamilyID, siblingSpec.UserID = "sibling-session", "sibling-family", "sibling-user"
	siblingSpec.Authentication.Proof.Subject = "sibling-user"
	siblingSpec.Lookup = siblingDigest
	sibling := f.observation
	sibling.Session, err = session.NewSession(siblingSpec)
	if err != nil {
		t.Fatal(err)
	}
	f.config.Sessions, err = session.NewSessionService(reader(func(ctx context.Context, lookup session.SessionLookup) (session.SessionObservation, error) {
		f.calls.Add(1)
		if _, bounded := ctx.Deadline(); !bounded || lookup.TenantID != f.scope.TenantID || len(lookup.Digests) != 1 {
			t.Fatal("selected session owner lost its bounded tenant lookup")
		}
		f.lastLookup = lookup
		f.lastLookup.Digests = append([]session.TokenDigest(nil), lookup.Digests...)
		if f.afterPrimary != nil {
			f.afterPrimary()
		}
		switch lookup.Digests[0] {
		case selectedSpec.Lookup:
			return f.observation, nil
		case siblingDigest:
			return sibling, nil
		default:
			return session.SessionObservation{}, nil
		}
	}), session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: f.scope.Audience,
		Clock: clock(f.config.Now), MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	f.config.ReadOnly = getSession(func(context.Context, session.GetRequest) (session.GetResult, error) {
		f.projectionReads++
		return session.GetResult{}, nil
	})
	f.config.AccountSet = &sessionhttp.GetAccountSetSelection{
		Origin: identityhttp.Origin(f.scope.Origin), Audience: f.scope.Audience, BootstrapKey: accountSetBootstrapKey(t),
		ReadContainer: func(ctx context.Context, scope session.SessionSetScope, credential session.SessionSetCredential) (session.SessionSet, time.Time, error) {
			f.containerReads++
			actual, actualErr := credential.Digest(accountSetBootstrapKey(t), scope)
			original, originalErr := f.container.Credential.Digest(accountSetBootstrapKey(t), f.scope)
			if _, bounded := ctx.Deadline(); !bounded || scope != f.scope || actualErr != nil || originalErr != nil || actual != original {
				t.Fatal("container owner did not receive bounded original custody in the selected exact scope")
			}
			return f.set, f.expiresAt, nil
		},
	}
	return f
}

func (f *accountSetGetFixture) request(selectedSlot bool) *http.Request {
	r := request(f.fixture, false)
	r.AddCookie(&f.marker)
	r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: f.siblingWire})
	r.AddCookie(&http.Cookie{Name: "__Host-identity-account-slot-1", Value: f.siblingWire})
	if selectedSlot {
		r.AddCookie(&http.Cookie{Name: "__Host-identity-account-slot-2", Value: f.wire})
	}
	return r
}

func assertAccountSetGetDenied(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	var got sessionhttp.GetResponse
	if json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Authenticated || got.Principal != nil || got.Session != nil || got.Anonymous != nil || got.Enrichment != nil {
		t.Fatal("denied account selection disclosed or authenticated a principal", w.Code)
	}
	if w.Code != http.StatusOK && w.Code < http.StatusBadRequest {
		t.Fatal("denied account selection returned an unexpected successful status", w.Code)
	}
}

func TestAccountSetGetUsesSelectedOriginalAndNativePrimary(t *testing.T) {
	f := newAccountSetGetFixture(t)
	w := serve(t, f.fixture, f.request(true))
	var got sessionhttp.GetResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil || !got.Authenticated || got.Principal == nil || got.Session == nil ||
		got.Principal.TenantID != "tenant-a" || got.Principal.UserID != "user-a" || got.Session.ID != "session-a" {
		t.Fatal("selected native account did not supply the authenticated response", w.Code)
	}
	spec, err := f.observation.Session.Bindings()
	if err != nil || f.containerReads != 1 || f.calls.Load() != 1 || f.projectionReads != 0 || len(f.lastLookup.Digests) != 1 || f.lastLookup.Digests[0] != spec.Lookup {
		t.Fatal("selected read replaced original session custody or used the ordinary projection")
	}
	for _, private := range []string{f.wire, f.siblingWire, f.marker.Value, "family-a", "sibling-user"} {
		if strings.Contains(w.Body.String(), private) {
			t.Fatal("selected read disclosed private or inactive sibling state")
		}
	}
}

func TestAccountSetGetDoesNotSubstituteAmbientOrSiblingAccount(t *testing.T) {
	for _, scenario := range []string{"missing selected slot", "inactive selected session", "no active selection", "missing container"} {
		t.Run(scenario, func(t *testing.T) {
			f := newAccountSetGetFixture(t)
			selectedSlot := true
			wantPrimary := int32(0)
			switch scenario {
			case "missing selected slot":
				selectedSlot = false
			case "inactive selected session":
				f.observation.Active = false
				wantPrimary = 1
			case "no active selection":
				spec, _ := f.set.Bindings()
				spec.ActiveSessionID = ""
				var err error
				f.set, err = session.NewSessionSet(spec)
				if err != nil {
					t.Fatal(err)
				}
			case "missing container":
				f.set, f.expiresAt = session.SessionSet{}, time.Time{}
			}
			w := serve(t, f.fixture, f.request(selectedSlot))
			assertAccountSetGetDenied(t, w)
			if f.containerReads != 1 || f.calls.Load() != wantPrimary || f.projectionReads != 0 {
				t.Fatal("unavailable selection fell back to an ambient or sibling account")
			}
		})
	}
}

func TestAccountSetGetRequiresExactNativeScopeAndSelectedMember(t *testing.T) {
	for _, mismatch := range []string{"tenant", "audience", "origin", "session", "user", "family"} {
		t.Run(mismatch, func(t *testing.T) {
			f := newAccountSetGetFixture(t)
			spec, _ := f.set.Bindings()
			switch mismatch {
			case "tenant":
				spec.TenantID = "foreign-tenant"
			case "audience":
				spec.Audience = "foreign-service"
			case "origin":
				spec.Origin = "https://foreign.example"
			case "session":
				spec.Members[1].SessionID, spec.ActiveSessionID = "foreign-session", "foreign-session"
			case "user":
				spec.Members[1].UserID = "foreign-user"
			case "family":
				spec.Members[1].FamilyID = "foreign-family"
			}
			var err error
			f.set, err = session.NewSessionSet(spec)
			if err != nil {
				t.Fatal(err)
			}
			w := serve(t, f.fixture, f.request(true))
			assertAccountSetGetDenied(t, w)
			if f.containerReads != 1 || f.projectionReads != 0 {
				t.Fatal("mismatched selected authority used another read profile")
			}
		})
	}
}

func TestAccountSetGetMalformedMarkerDeniesBeforeAuthority(t *testing.T) {
	for _, scenario := range []string{"malformed", "duplicate", "foreign scope"} {
		t.Run(scenario, func(t *testing.T) {
			f := newAccountSetGetFixture(t)
			switch scenario {
			case "malformed":
				f.marker.Value = "not-a-sealed-container"
			case "foreign scope":
				foreign := f.scope
				foreign.ContainerID, foreign.Audience = "", "foreign-service"
				holder, err := accountSetBrowserCodec(t).New(foreign)
				if err != nil {
					t.Fatal(err)
				}
				f.marker, err = holder.Cookie()
				if err != nil {
					t.Fatal(err)
				}
			}
			r := f.request(true)
			if scenario == "duplicate" {
				r.AddCookie(&f.marker)
			}
			w := serve(t, f.fixture, r)
			assertAccountSetGetDenied(t, w)
			if w.Code < 400 || w.Code >= 500 || f.containerReads != 0 || f.calls.Load() != 0 || f.projectionReads != 0 {
				t.Fatal("invalid selected marker reached authority or ordinary fallback", w.Code)
			}
		})
	}
}

func TestAccountSetGetOrdinaryProfileRemainsOutsideMarkerSelection(t *testing.T) {
	for _, scenario := range []string{"missing marker", "other exact origin"} {
		t.Run(scenario, func(t *testing.T) {
			f := newAccountSetGetFixture(t)
			f.config.ReadOnly = getSession(func(ctx context.Context, in session.GetRequest) (session.GetResult, error) {
				f.projectionReads++
				return f.config.Sessions.Get(ctx, in)
			})
			r := request(f.fixture, false)
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: f.siblingWire})
			r.AddCookie(&http.Cookie{Name: "__Host-identity-account-slot-2", Value: f.wire})
			if scenario == "other exact origin" {
				f.config.Network.TenantHosts = append(f.config.Network.TenantHosts, identityhttp.TenantHost{Host: "other.example", TenantID: "tenant-a"})
				r.Host = "other.example"
				r.AddCookie(&f.marker)
			}
			w := serve(t, f.fixture, r)
			var got sessionhttp.GetResponse
			if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil || !got.Authenticated || got.Principal == nil || got.Session == nil ||
				got.Principal.UserID != "sibling-user" || got.Session.ID != "sibling-session" || f.containerReads != 0 || f.projectionReads != 1 || f.calls.Load() != 1 {
				t.Fatal("ordinary read profile changed without an exact selected marker", w.Code)
			}
		})
	}
}

func TestAccountSetGetContainerAbsoluteCutoffCannotBeExtended(t *testing.T) {
	for _, scenario := range []string{"already expired", "expires during primary read"} {
		t.Run(scenario, func(t *testing.T) {
			f := newAccountSetGetFixture(t)
			f.expiresAt = f.now
			if scenario == "expires during primary read" {
				f.expiresAt = f.now.Add(time.Second)
				f.afterPrimary = func() { f.now = f.expiresAt }
			}
			w := serve(t, f.fixture, f.request(true))
			assertAccountSetGetDenied(t, w)
			if f.containerReads != 1 || f.projectionReads != 0 {
				t.Fatal("expired original container evidence was renewed or replaced")
			}
		})
	}
}

func TestAccountSetSignoutRevokesAndClearsOnlySelectedOriginal(t *testing.T) {
	accounts := newAccountSetGetFixture(t)
	logout := newLogout(t, session.CredentialCookie)
	logout.config.AccountSet = accounts.config.AccountSet
	request := func(selected bool) *http.Request {
		r := logoutRequest(logout, false)
		r.Header.Set("X-CSRF-Token", logout.csrf)
		r.AddCookie(&accounts.marker)
		// A valid ordinary cookie must not be used, even without the selected
		// slot. Only the exact native slot may authorize the effect.
		r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: logout.wire})
		r.AddCookie(&http.Cookie{Name: "__Host-identity-account-slot-1", Value: accounts.siblingWire})
		if selected {
			r.AddCookie(&http.Cookie{Name: "__Host-identity-account-slot-2", Value: logout.wire})
		}
		return r
	}
	missing := logoutServe(t, logout, request(false))
	if missing.Code != http.StatusForbidden || logout.executions != 0 || len(missing.Result().Cookies()) != 0 {
		t.Fatal("missing selected slot revoked or cleared an ambient session", missing.Code)
	}
	good := logoutServe(t, logout, request(true))
	var result sessionhttp.SignOutResponse
	if good.Code != http.StatusOK || json.Unmarshal(good.Body.Bytes(), &result) != nil || !result.SignedOut || logout.executions != 1 {
		t.Fatal("selected original did not commit signout", good.Code)
	}
	cookies := good.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "__Host-identity-account-slot-2" || cookies[0].Value != "" || cookies[0].MaxAge != -1 ||
		cookies[0].Domain != "" || cookies[0].Path != "/" || !cookies[0].Secure || !cookies[0].HttpOnly {
		t.Fatal("account signout cleared a different cookie or changed its scope")
	}
}

func TestAccountSetSignoutDoesNotRestartContainerDeadline(t *testing.T) {
	accounts := newAccountSetGetFixture(t)
	logout := newLogout(t, session.CredentialCookie)
	logout.config.AccountSet = accounts.config.AccountSet
	const remaining = 100 * time.Millisecond
	accounts.expiresAt = accounts.now.Add(remaining)
	var checks int
	logout.config.Now = func() time.Time {
		checks++
		// Pause during the final admission sample, after reading the wall
		// clock but before the handler can install its cancellation deadline.
		if checks == 5 {
			time.Sleep(remaining + 25*time.Millisecond)
		}
		return accounts.now
	}
	r := logoutRequest(logout, false)
	r.Header.Set("X-CSRF-Token", logout.csrf)
	r.AddCookie(&accounts.marker)
	r.AddCookie(&http.Cookie{Name: "__Host-identity-account-slot-2", Value: logout.wire})
	response := logoutServe(t, logout, r)
	if checks < 5 || response.Code != http.StatusServiceUnavailable || logout.executions != 0 || len(response.Result().Cookies()) != 0 {
		t.Fatalf("elapsed container deadline authorized logout: status=%d, effects=%d, clock checks=%d", response.Code, logout.executions, checks)
	}
}
