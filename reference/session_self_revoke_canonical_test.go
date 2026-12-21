package reference

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

type canonicalRevokePreparationClock struct{ now time.Time }

func (c *canonicalRevokePreparationClock) Now() time.Time { return c.now }

type canonicalRevokePreparationReader struct{ observation session.SessionObservation }

func (r canonicalRevokePreparationReader) ObserveSession(context.Context, session.SessionLookup) (session.SessionObservation, error) {
	return r.observation, nil
}

func canonicalRevokePreparationFixture(t *testing.T) (*sessionSelfRevokeState, session.GetResult, session.Session, session.CSRFToken, session.CSRFKey, *canonicalRevokePreparationClock) {
	t.Helper()
	record := syntheticDisplaySource(t)
	spec, _ := record.Bindings()
	spec.TenantID, spec.UserID = "AQEBAQEBAQEBAQEBAQEBAQ", "AgICAgICAgICAgICAgICAg"
	spec.SessionID = "AwMDAwMDAwMDAwMDAwMDAw"
	spec.Authentication = session.AuthenticationMetadata{Kind: session.AuthenticationVerified, Proof: authentication.Proof{ID: "BQUFBQUFBQUFBQUFBQUFBQ", Tenant: string(spec.TenantID), Subject: string(spec.UserID), Method: "password", Assurance: authentication.AssuranceSingleFactor, Purpose: "session-issue", Audience: spec.Audience, IssuedAt: spec.IssuedAt.Add(-time.Minute), ExpiresAt: spec.IssuedAt.Add(time.Minute)}, ProofVersion: 1, CredentialID: "password", CredentialVersion: 1}
	lookup, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	spec.Lookup, err = token.Digest(lookup, string(spec.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	proof, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewCSRFKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := proof.Digest(key, session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version})
	if err != nil {
		t.Fatal(err)
	}
	record, err = session.NewSessionWithCSRF(spec, csrf)
	if err != nil {
		t.Fatal(err)
	}
	clock := &canonicalRevokePreparationClock{spec.IssuedAt.Add(time.Second)}
	reader, err := session.NewSessionService(canonicalRevokePreparationReader{session.SessionObservation{Session: record, Current: spec.Authority, Active: true, ReadStartedAt: clock.now, ValidUntil: clock.now.Add(20 * time.Second)}}, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: spec.Audience, Clock: clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{lookup}})
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	caller, err := reader.Get(t.Context(), session.GetRequest{TenantID: spec.TenantID, Credential: credential})
	if err != nil || !caller.Authenticated {
		t.Fatal("original synthetic caller admission", err)
	}
	spec.SessionID = "BAQEBAQEBAQEBAQEBAQEBA"
	target, err := session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	return &sessionSelfRevokeState{reader: reader, canonicalLifecycle: true}, caller, target, proof, key, clock
}

func TestCanonicalSessionSelfRevokePreparationRetainsOriginalEventAndCustody(t *testing.T) {
	owner, caller, target, proof, key, clock := canonicalRevokePreparationFixture(t)
	spec, _ := target.Bindings()
	op := session.CanonicalRevokeOneOperation()
	binding := identity.CommandBinding{CommandID: "BgYGBgYGBgYGBgYGBgYGBg", TenantID: spec.TenantID, UserID: spec.UserID, ActorID: identity.ActorID(spec.UserID), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, RecordID: spec.SessionID, PolicyID: "session-policy", PolicyVersion: 1, CorrelationID: "BwcHBwcHBwcHBwcHBwcHBw"}
	event := identity.LifecycleEventID("CAgICAgICAgICAgICAgICA")
	request, err := owner.prepareSelfRevokeRequest(caller, target, binding, proof, key, event)
	if err != nil {
		t.Fatal("selected actual root preparation missing", err)
	}
	command, _ := request.Command()
	selected, ok := command.CanonicalRevokeOne()
	if !ok || selected.Binding != binding || selected.EventID != event || selected.Session != target || request.Caller() != caller.Session || !request.ValidUntil().Equal(caller.ValidUntil()) {
		t.Fatal("selected native intent changed original event/source/target/deadline")
	}
	if _, legacy := command.RevokeOne(); legacy {
		t.Fatal("selected request was converted through a legacy command")
	}
	retained, strict := request.CSRFToken()
	if !strict || retained != proof || request.Validate(owner.reader, clock.now) != nil {
		t.Fatal("original cookie synchronizer/admission custody was lost")
	}
	for _, bad := range []identity.LifecycleEventID{"", identity.LifecycleEventID(binding.CommandID), "invalid"} {
		if _, err := owner.prepareSelfRevokeRequest(caller, target, binding, proof, key, bad); err == nil {
			t.Fatal("invalid selected event entered native intent")
		}
	}
	if _, err := owner.prepareSelfRevokeRequest(session.GetResult{}, target, binding, proof, key, event); !errors.Is(err, session.ErrUnauthenticated) {
		t.Fatal("public caller reconstruction acquired original admission", err)
	}
	if _, err := owner.prepareSelfRevokeRequest(caller, target, binding, session.CSRFToken{}, key, event); !errors.Is(err, session.ErrCSRFDenied) {
		t.Fatal("selected preparation bypassed original cookie synchronizer", err)
	}
	clock.now = caller.ValidUntil()
	if _, err := owner.prepareSelfRevokeRequest(caller, target, binding, proof, key, event); !errors.Is(err, session.ErrUnauthenticated) {
		t.Fatal("selected preparation renewed the original exclusive deadline", err)
	}
}

func TestCanonicalSessionSelfRevokeCannotSelectLegacyOwnerOrRequest(t *testing.T) {
	owner, caller, target, proof, key, _ := canonicalRevokePreparationFixture(t)
	op := session.RevokeOneOperation()
	spec, _ := target.Bindings()
	binding := identity.CommandBinding{CommandID: "BgYGBgYGBgYGBgYGBgYGBg", TenantID: spec.TenantID, UserID: spec.UserID, ActorID: identity.ActorID(spec.UserID), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, RecordID: spec.SessionID, PolicyID: "session-policy", PolicyVersion: 1, CorrelationID: "BwcHBwcHBwcHBwcHBwcHBw"}
	if _, err := owner.prepareSelfRevokeRequest(caller, target, binding, proof, key, "CAgICAgICAgICAgICAgICA"); err == nil {
		t.Fatal("selected profile accepted legacy binding")
	}
	owner.canonicalLifecycle = false
	request, err := owner.prepareSelfRevokeRequest(caller, target, binding, proof, key, "")
	if err != nil {
		t.Fatal("legacy opaque preparation changed", err)
	}
	command, _ := request.Command()
	if _, ok := command.RevokeOne(); !ok {
		t.Fatal("unselected legacy request became canonical")
	}
	if _, err := owner.prepareSelfRevokeRequest(caller, target, binding, proof, key, "CAgICAgICAgICAgICAgICA"); err == nil {
		t.Fatal("legacy profile silently consumed selected event identity")
	}
	if _, err := owner.RevokeCanonicalWithAdmission(t.Context(), sessionhttp.SelfRevokeInput{}, nil); err == nil {
		t.Fatal("legacy owner entered selected callback port")
	}
}

func TestCanonicalSessionSelfRevokeSelectionRequiresExplicitRetainedHistory(t *testing.T) {
	c := StoreConfiguration{Session: &SessionConfiguration{}, HTTPSession: &HTTPSessionConfiguration{SelfRevoke: true, CanonicalSelfRevokeLifecycle: true}}
	if err := validateCanonicalSessionSelfRevokeSelection(c); err == nil {
		t.Fatal("selected route accepted missing retained history")
	}
	c.Session.CanonicalLifecycleHistory = true
	if err := validateCanonicalSessionSelfRevokeSelection(c); err != nil {
		t.Fatal(err)
	}
	c.Velocity.Tenants = []string{"legacy-directory-tenant"}
	if err := validateCanonicalSessionSelfRevokeSelection(c); err == nil {
		t.Fatal("selected canonical envelope silently normalized a directory tenant")
	}
	c.Velocity.Tenants = []string{"AQEBAQEBAQEBAQEBAQEBAQ"}
	c.HTTPSession.SelfRevoke = false
	if err := validateCanonicalSessionSelfRevokeSelection(c); err == nil {
		t.Fatal("selected canonical route acquired missing legacy caller owner")
	}
	c.HTTPSession.CanonicalSelfRevokeLifecycle = false
	if err := validateCanonicalSessionSelfRevokeSelection(c); err != nil || !c.Session.CanonicalLifecycleHistory {
		t.Fatal("disabling HTTP removed retained history", err)
	}
}

func TestCanonicalSessionLifecycleHistorySharesVelocitySelectionInEitherOrder(t *testing.T) {
	ctx := t.Context()
	legacy, err := infrastructureMigrationCatalog(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	state := &storeState{config: VelocityStoreConfiguration{Schema: "risk_store"}, features: &featureState{session: &sessionState{canonicalLifecycleHistory: true}}}
	state.velocityPublication, err = newVelocityPublicationLifecycle(canonicalVelocityPublicationSelection())
	if err != nil {
		t.Fatal(err)
	}
	stores := StoreSet{state: state}
	velocity, err := stores.velocityPublicationMigrationCatalog(ctx, legacy)
	if err != nil {
		t.Fatal("existing velocity canonical owner changed", err)
	}
	both, err := stores.canonicalSessionLifecycleMigrationCatalog(ctx, velocity)
	if err != nil || !reflect.DeepEqual(velocity, both) {
		t.Fatal("session selection duplicated existing velocity canonical history", err)
	}
	sessionFirst, err := stores.canonicalSessionLifecycleMigrationCatalog(ctx, legacy)
	if err != nil {
		t.Fatal(err)
	}
	reversed, err := stores.velocityPublicationMigrationCatalog(ctx, sessionFirst)
	if err != nil || !reflect.DeepEqual(both, reversed) {
		t.Fatal("selection order changed shared outbox owner/history/guards", err)
	}
}

func TestCanonicalSessionLifecycleHistoryUsesExistingOutboxOwnerAndSafeDisable(t *testing.T) {
	ctx := t.Context()
	legacy, err := infrastructureMigrationCatalog(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	state := &storeState{features: &featureState{session: &sessionState{canonicalLifecycleHistory: true}}}
	stores := StoreSet{state: state}
	selected, err := stores.canonicalSessionLifecycleMigrationCatalog(ctx, legacy)
	if err != nil {
		t.Fatal("selected existing outbox suffix was not composed", err)
	}
	want, err := (identityoutbox.CanonicalLifecycleMigrationSource{}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var found int
	for i, history := range selected {
		if history.namespace == "identity_outbox" {
			found++
			if !reflect.DeepEqual(history.history, want) || !history.nativeOnly || !history.nativeAfterReference {
				t.Fatal("selected canonical history changed upstream prefix or execution mode")
			}
		} else if !reflect.DeepEqual(history, legacy[i]) {
			t.Fatal("canonical selection changed an unrelated infrastructure owner")
		}
	}
	if found != 1 {
		t.Fatal("selected profile created another outbox owner")
	}
	// This is also the velocity-first composition: a second selection must
	// retain exact source and guards rather than append another suffix.
	again, err := stores.canonicalSessionLifecycleMigrationCatalog(ctx, selected)
	if err != nil || !reflect.DeepEqual(selected, again) {
		t.Fatal("two selected profiles duplicated/reframed shared outbox history", err)
	}
	state.features.session.selfRevoke = nil
	retained, err := stores.canonicalSessionLifecycleMigrationCatalog(ctx, legacy)
	if err != nil || !reflect.DeepEqual(selected, retained) {
		t.Fatal("disabling runtime selected owner dropped installed canonical history", err)
	}
	state.features.session.canonicalLifecycleHistory = false
	ordinary, err := stores.canonicalSessionLifecycleMigrationCatalog(ctx, legacy)
	if err != nil || !reflect.DeepEqual(legacy, ordinary) {
		t.Fatal("default graph changed legacy infrastructure history", err)
	}
}
