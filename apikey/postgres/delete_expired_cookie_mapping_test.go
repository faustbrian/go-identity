package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	auth3 "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

type expiryCookieMappingClock struct{ at time.Time }

func (c expiryCookieMappingClock) Now() time.Time { return c.at }

// This reader supplies deterministic structural mapping input only. Genuine
// primary authority and protected Work remain the PostgreSQL consumer's proof.
type expiryCookieMappingReader struct{ observation session.SessionObservation }

func (r expiryCookieMappingReader) ObserveSession(context.Context, session.SessionLookup) (session.SessionObservation, error) {
	return r.observation, nil
}

func expiryCookieMappingFixture(t *testing.T) (*expiryPhase, DeleteExpiredCookieRequest) {
	t.Helper()
	x := creationFixture(t)
	spec, err := x.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	spec.Authentication.Proof.ID = "AQEBAQEBAQEBAQEBAQEBAQ"
	spec.Authentication.Proof.Purpose = session.PasswordMFAPrimaryPurpose
	vector, _ := spec.Authority.Bindings()
	vector.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "factor/user-a", Version: 7}}
	spec.Authority, err = session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	remember, _ := spec.Remember.Bindings()
	factor, err := session.NewMFAAuthentication(session.MFAAuthenticationSpec{
		CommandID: "AgICAgICAgICAgICAgICAg", PrimaryCommandID: identity.CommandID(spec.Authentication.Proof.ID),
		ContinuationID: "BQUFBQUFBQUFBQUFBQUFBQ", ContinuationScopeDigest: [32]byte{1},
		Method: "totp", FactorID: "BgYGBgYGBgYGBgYGBgYGBg", EnrollmentVersion: 3,
		FactorAuthorityVersion: 7, ContinuationVersion: 1, Remember: remember,
		VerifiedAt: spec.IssuedAt, ValidUntil: spec.Authentication.Proof.ExpiresAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	r := expiryCookieRequestFixture(t)
	token, err := session.ParseToken(x.Bearer.Token())
	if err != nil {
		t.Fatal(err)
	}
	r.Credential, err = session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	csrfKey, err := session.NewCSRFKey(13, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := r.CSRF.Digest(csrfKey, session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version})
	if err != nil {
		t.Fatal(err)
	}
	original, err := session.NewSessionWithPasswordMFAAndCSRF(spec, factor, csrf)
	if err != nil {
		t.Fatal(err)
	}
	lookup, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	clock := expiryCookieMappingClock{x.VerifiedAt}
	reader := expiryCookieMappingReader{session.SessionObservation{Session: original, Current: spec.Authority, Active: true, ReadStartedAt: x.ReadStartedAt, ValidUntil: x.ValidUntil}}
	sessions, err := session.NewSessionService(reader, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: spec.Audience, Clock: clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{lookup}})
	if err != nil {
		t.Fatal(err)
	}
	observed, err := sessions.Get(context.Background(), session.GetRequest{TenantID: r.TenantID, Credential: r.Credential})
	if err != nil || !observed.Authenticated {
		t.Fatal("mapping fixture could not retain public SessionService custody", err)
	}
	op := deleteExpiredOperation()
	x.Binding.OperationID, x.Binding.SchemaID, x.Binding.SchemaVersion, x.Binding.RecordID = op.OperationID, op.SchemaID, op.SchemaVersion, string(x.Binding.CommandID)
	intent, err := identity.NewRequestIntent([]identity.FeatureField{{Name: "apikey.expiry.intent", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: []byte{1}}}})
	if err != nil {
		t.Fatal(err)
	}
	native := &Service{config: func() ServiceConfig {
		return ServiceConfig{Clock: clock, PolicyID: x.Binding.PolicyID, PolicyVersion: x.Binding.PolicyVersion}
	}}
	owner := &DeleteExpiredCookieService{native: native, config: DeleteExpiredCookieConfig{Sessions: sessions, CSRFKey: csrfKey}}
	p := &expiryPhase{service: native, request: r.page(), cookie: &expiryCookieAdmission{owner: owner, credential: r.Credential, token: r.CSRF},
		observed: observed, status: x.OwnerStatus, profiles: []apikey.Configuration{x.Configuration}, authorities: []apikey.ConfigurationAuthorityBinding{x.ConfigurationAuthority},
		binding: x.Binding, intent: intent, started: x.ReadStartedAt, verified: x.VerifiedAt, until: observed.ValidUntil(), position: expiryPosition{ConfigurationID: x.Configuration.Spec().ID, Cutoff: x.ReadStartedAt}}
	return p, r
}

func TestDeleteExpiredCookieMappingKeepsOpaqueCustodyOutsideCommand(t *testing.T) {
	p, r := expiryCookieMappingFixture(t)
	if err := p.mapCommand(); err != nil {
		t.Fatal("exact native cookie mapping denied", err)
	}
	if _, bearer := p.command.SessionToken(); bearer {
		t.Fatal("cookie was cast to bearer custody")
	}
	spec, ok := p.command.Feature()
	bound, boundOK := p.cookie.original.Binding()
	if !ok || !boundOK || spec.Binding != p.binding || bound != p.binding || spec.Operation != deleteExpiredOperation() || p.cookie.original.Caller() != p.observed.Session {
		t.Fatal("original batch or session custody changed")
	}
	csrf, err := r.CSRF.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range spec.Fields {
		if strings.Contains(field.Value.Text, csrf) || strings.Contains(string(field.Value.Bytes), csrf) {
			t.Fatal("synchronizer entered retained feature fields")
		}
	}
	for _, foreign := range []func(*expiryPhase){
		func(p *expiryPhase) { p.binding.ActorID = "other-human" },
		func(p *expiryPhase) { p.binding.UserID = "other-human" },
		func(p *expiryPhase) { p.binding.TenantID = "other-tenant" },
		func(p *expiryPhase) { p.binding.RecordID = "other-batch" },
	} {
		other, _ := expiryCookieMappingFixture(t)
		foreign(other)
		if err := other.mapCommand(); err == nil {
			t.Fatal("foreign original custody mapped")
		}
	}
}

func TestDeleteExpiredCookieWorkRejectsMissingCustodyAndWrongTransport(t *testing.T) {
	p, _ := expiryCookieMappingFixture(t)
	if err := p.mapCommand(); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*expiryPhase){
		func(p *expiryPhase) { p.cookie.original = session.APIKeyExpiryAdministrator{} },
		func(p *expiryPhase) { p.cookie.credential = session.Credential{} },
		func(p *expiryPhase) { p.binding.UserID = "other-human" },
		func(p *expiryPhase) {
			token, err := session.NewToken(32)
			if err != nil {
				t.Fatal(err)
			}
			p.cookie.credential, err = session.NewCredential(session.CredentialCookie, token)
			if err != nil {
				t.Fatal(err)
			}
		},
	} {
		bad := *p
		cookie := *p.cookie
		bad.cookie = &cookie
		mutate(&bad)
		if err := bad.requireCookieActor(context.Background(), kernel.Work{}, bad.command); err == nil {
			t.Fatal("missing custody or foreign original possession accepted")
		}
	}
}

func TestDeleteExpiredCookieDeadlineRetainsOriginalPrimaryAndFactorFreshness(t *testing.T) {
	p, _ := expiryCookieMappingFixture(t)
	spec, _ := p.observed.Session.Bindings()
	factor, _ := p.observed.Session.MFAAuthentication().Bindings()
	remember, _ := spec.Remember.Bindings()
	want := minTime(spec.Authentication.Proof.IssuedAt.Add(remember.FreshFor), factor.VerifiedAt.Add(15*time.Minute)).Truncate(time.Microsecond)
	if got := expiryProofDeadline(p.observed.Session, true); got != want {
		t.Fatal("cookie deadline renewed an original authentication")
	}
	if got := expiryProofDeadline(p.observed.Session, false); got != managementProofDeadline(spec) {
		t.Fatal("bearer deadline changed")
	}
	if got := expiryProofDeadline(session.Session{}, true); !got.IsZero() {
		t.Fatal("absent original supplied a freshness window")
	}
	if err := p.mapCommand(); err != nil {
		t.Fatal(err)
	}
	p.service.config = func() ServiceConfig { return ServiceConfig{Clock: expiryCookieMappingClock{p.until}} }
	if err := p.requireCookieWindow(context.Background()); err == nil {
		t.Fatal("exclusive original admission deadline was renewed")
	}
	// Keep the fixture's single-factor assurance explicit: completed TOTP is
	// separately retained, never converted into a stronger password proof.
	if auth3.Assurance(spec.Authentication.Proof.Assurance) != auth3.AssuranceSingleFactor {
		t.Fatal("mapping upgraded original password assurance")
	}
}

func TestDeleteExpiredCookieIntentSeparatesTransportWithoutBindingFreshSession(t *testing.T) {
	p, r := expiryCookieMappingFixture(t)
	bearer, err := expiryPageIntent(r.page(), p.profiles, p.binding.PolicyID, p.binding.PolicyVersion, false)
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := expiryPageIntent(r.page(), p.profiles, p.binding.PolicyID, p.binding.PolicyVersion, true)
	if err != nil {
		t.Fatal(err)
	}
	bearerFields, _ := bearer.Fields()
	cookieFields, _ := cookie.Fields()
	if reflect.DeepEqual(bearerFields, cookieFields) {
		t.Fatal("weaker bearer admission shared cookie request intent")
	}
	// Existing published bearer request fingerprints must not change.
	specs := []apikey.ConfigurationSpec{p.profiles[0].Spec()}
	wire, err := json.Marshal(struct {
		Cursor        string
		Limit         uint16
		Profiles      []apikey.ConfigurationSpec
		PolicyID      string
		PolicyVersion uint64
	}{r.Cursor, r.Limit, specs, p.binding.PolicyID, p.binding.PolicyVersion})
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(wire)
	if len(bearerFields) != 1 || !reflect.DeepEqual(bearerFields[0].Value.Bytes, want[:]) {
		t.Fatal("existing bearer fingerprint changed")
	}
	// A different allowed original session/credential does not enter page intent.
	fresh := r
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	fresh.Credential, err = session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	fresh.CSRF, err = session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	freshIntent, err := expiryPageIntent(fresh.page(), p.profiles, p.binding.PolicyID, p.binding.PolicyVersion, true)
	if err != nil {
		t.Fatal(err)
	}
	freshFields, _ := freshIntent.Fields()
	if !reflect.DeepEqual(cookieFields, freshFields) {
		t.Fatal("fresh allowed administrator session changed original page intent")
	}
}
