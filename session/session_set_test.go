package session_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

const testSetOrigin = "https://identity.example"

type setFixture struct {
	selector *session.ActiveSessionSelector
	clock    *mutableIssueClock
	empty    session.SessionSet
	proofs   []session.SessionSetAuthorization
}

func openSetFixture(t *testing.T, maximum uint8) setFixture {
	t.Helper()
	_, _, now, _, config, _ := validationFixture(t)
	csrfKey, err := session.NewCSRFKey(5, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	observations := make(map[session.TokenDigest]session.SessionObservation)
	owner, err := session.NewSessionService(observedSession(func(_ context.Context, in session.SessionLookup) (session.SessionObservation, error) {
		return observations[in.Digests[0]], nil
	}), config)
	if err != nil {
		t.Fatal(err)
	}
	var proofs []session.SessionSetAuthorization
	for i, suffix := range []string{"a", "b", "c"} {
		row := sessionSpec(t)
		row.SessionID, row.FamilyID, row.UserID = "session-"+suffix, "family-"+suffix, identity.UserID("user-"+suffix)
		row.Authentication.Proof.Subject = string(row.UserID)
		token, err := session.NewToken(32)
		if err != nil {
			t.Fatal(err)
		}
		row.Lookup, err = token.Digest(config.LookupKeys[0], string(row.TenantID))
		if err != nil {
			t.Fatal(err)
		}
		csrf, err := session.NewCSRFToken()
		if err != nil {
			t.Fatal(err)
		}
		sync, err := csrf.Digest(csrfKey, session.CSRFBinding{TenantID: row.TenantID, SessionID: row.SessionID, SessionVersion: row.Version})
		if err != nil {
			t.Fatal(err)
		}
		record, err := session.NewSessionWithCSRF(row, sync)
		if err != nil {
			t.Fatal(err)
		}
		observations[row.Lookup] = session.SessionObservation{Session: record, Current: row.Authority, Active: true, ReadStartedAt: now.now, ValidUntil: now.now.Add(time.Duration(19-i) * time.Second)}
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal(err)
		}
		current, err := owner.Get(t.Context(), session.GetRequest{TenantID: row.TenantID, Credential: credential})
		if err != nil || !current.Authenticated {
			t.Fatal("original browser did not authenticate", err)
		}
		proofs = append(proofs, session.SessionSetAuthorization{Admission: current, Synchronizer: csrf})
	}
	policy, err := session.NewMaximumSessionsPolicy(maximum)
	if err != nil {
		t.Fatal(err)
	}
	selector, err := session.NewActiveSessionSelector(owner, []session.CSRFKey{csrfKey}, policy)
	if err != nil {
		t.Fatal(err)
	}
	set, err := session.NewSessionSet(session.SessionSetSpec{ContainerID: "owned-browser-set", TenantID: "tenant-a", Audience: config.Audience, Origin: testSetOrigin})
	if err != nil {
		t.Fatal(err)
	}
	return setFixture{selector, now, set, proofs}
}

func (f setFixture) twoAccounts(t *testing.T) session.SessionSet {
	t.Helper()
	first, err := f.selector.PrepareEnrollment(f.empty, testSetOrigin, session.SessionSetAuthorization{}, f.proofs[0])
	if err != nil {
		t.Fatal("first original session could not open the set", err)
	}
	second, err := f.selector.PrepareEnrollment(first.Next(), testSetOrigin, f.proofs[0], f.proofs[1])
	if err != nil {
		t.Fatal("second original session could not join the set", err)
	}
	return second.Next()
}

func testSelectActiveRequest(t *testing.T, version uint64) session.SelectActiveRequest {
	t.Helper()
	key, err := identity.NewIdempotencyKey([]byte("test-session-select-key"))
	if err != nil {
		t.Fatal(err)
	}
	return session.SelectActiveRequest{ContainerID: "owned-browser-set", TargetSessionID: "session-b", ExpectedSetVersion: version, IdempotencyKey: key}
}

func TestSessionSetSwitchRetainsBothOriginalSessionsAndDeadline(t *testing.T) {
	f := openSetFixture(t, 2)
	set := f.twoAccounts(t)
	before, err := set.Bindings()
	if err != nil || before.Version != 2 || before.ActiveSessionID != "session-a" || len(before.Members) != 2 || before.Members[0].Slot != 1 || before.Members[1].Slot != 2 {
		t.Fatal("enrollment changed the active account or confused cookie slots", err)
	}
	switching, err := f.selector.PrepareSelection(set, testSetOrigin, testSelectActiveRequest(t, before.Version), f.proofs[0], f.proofs[1])
	if err != nil {
		t.Fatal("exact member could not be selected", err)
	}
	next, _ := switching.Next().Bindings()
	if next.Version != 3 || next.ActiveSessionID != "session-b" || before.Members[0] != next.Members[0] || before.Members[1] != next.Members[1] || switching.Target() != f.proofs[1].Admission.Session {
		t.Fatal("switch changed the original session, family or membership")
	}
	cutoff := f.proofs[1].Admission.ValidUntil()
	if !switching.ValidUntil().Equal(cutoff) || switching.ValidateAt(cutoff.Add(-time.Millisecond)) != nil || !errors.Is(switching.ValidateAt(cutoff), session.ErrUnauthenticated) {
		t.Fatal("selection renewed one original admission window")
	}
	before.Members[0].SessionID = "changed"
	current, _ := set.Bindings()
	if current.Members[0].SessionID != "session-a" || current.Version != 2 {
		t.Fatal("the transition modified original caller-owned set state")
	}
}

func TestSessionSetSelectionFailsClosedOnWrongScopeMembershipAndVersion(t *testing.T) {
	f := openSetFixture(t, 2)
	set := f.twoAccounts(t)
	foreign := openSetFixture(t, 2)
	forged := f.proofs[1]
	forged.Admission.Session = f.proofs[0].Admission.Session
	for _, variant := range []struct {
		name, origin    string
		current, target session.SessionSetAuthorization
		change          func(*session.SelectActiveRequest)
		want            error
	}{
		{"foreign origin", "https://foreign.example", f.proofs[0], f.proofs[1], nil, session.ErrSessionSetForbidden},
		{"other reader", testSetOrigin, f.proofs[0], foreign.proofs[1], nil, session.ErrUnauthenticated},
		{"substituted session", testSetOrigin, f.proofs[0], forged, nil, session.ErrUnauthenticated},
		{"wrong synchronizer", testSetOrigin, session.SessionSetAuthorization{Admission: f.proofs[0].Admission, Synchronizer: f.proofs[1].Synchronizer}, f.proofs[1], nil, session.ErrCSRFDenied},
		{"non-member", testSetOrigin, f.proofs[0], f.proofs[2], func(r *session.SelectActiveRequest) { r.TargetSessionID = "session-c" }, session.ErrSessionSetForbidden},
		{"other container", testSetOrigin, f.proofs[0], f.proofs[1], func(r *session.SelectActiveRequest) { r.ContainerID = "other-browser-set" }, session.ErrSessionSetForbidden},
		{"stale version", testSetOrigin, f.proofs[0], f.proofs[1], func(r *session.SelectActiveRequest) { r.ExpectedSetVersion = 0 }, session.ErrSessionSetConflict},
	} {
		t.Run(variant.name, func(t *testing.T) {
			r := testSelectActiveRequest(t, 2)
			if variant.change != nil {
				variant.change(&r)
			}
			transition, err := f.selector.PrepareSelection(set, variant.origin, r, variant.current, variant.target)
			if !errors.Is(err, variant.want) || transition.Next() != (session.SessionSet{}) {
				t.Fatal("invalid selection yielded a write plan", err)
			}
		})
	}
	if transition, err := f.selector.PrepareEnrollment(set, testSetOrigin, f.proofs[0], f.proofs[2]); !errors.Is(err, session.ErrSessionSetFull) || transition.Next() != (session.SessionSet{}) {
		t.Fatal("maximum selection silently evicted or accepted another account", err)
	}
	f.clock.now = f.proofs[1].Admission.ValidUntil()
	if transition, err := f.selector.PrepareSelection(set, testSetOrigin, testSelectActiveRequest(t, 2), f.proofs[0], f.proofs[1]); !errors.Is(err, session.ErrUnauthenticated) || transition.Next() != (session.SessionSet{}) {
		t.Fatal("expired member admission gained a new write plan", err)
	}
}

func TestSessionSetExplicitSelfSelectionDoesNotBorrowPreviousAccount(t *testing.T) {
	f := openSetFixture(t, 2)
	set := f.twoAccounts(t)
	before, _ := set.Bindings()
	request := testSelectActiveRequest(t, before.Version)
	if _, err := f.selector.PrepareSelection(set, testSetOrigin, request, f.proofs[1], f.proofs[1]); !errors.Is(err, session.ErrSessionSetForbidden) {
		t.Fatal("ordinary cross-account policy no longer requires its active caller", err)
	}
	transition, err := f.selector.PrepareSelfSelection(set, testSetOrigin, request, f.proofs[1], f.proofs[1])
	if err != nil {
		t.Fatal("live retained member cannot explicitly select their own slot", err)
	}
	after, err := transition.Next().Bindings()
	if err != nil || after.ActiveSessionID != request.TargetSessionID || after.Version != before.Version+1 || !slices.Equal(after.Members, before.Members) ||
		transition.Caller() != f.proofs[1].Admission.Session || transition.Target() != f.proofs[1].Admission.Session || !transition.ValidUntil().Equal(f.proofs[1].Admission.ValidUntil()) {
		t.Fatal("self-selection substituted or renewed a member", err)
	}
	if out, err := f.selector.PrepareSelfSelection(set, testSetOrigin, request, f.proofs[0], f.proofs[1]); !errors.Is(err, session.ErrSessionSetForbidden) || out.Next() != (session.SessionSet{}) {
		t.Fatal("self selection let one account act as another", err)
	}
	request.ExpectedSetVersion--
	if out, err := f.selector.PrepareSelfSelection(set, testSetOrigin, request, f.proofs[1], f.proofs[1]); !errors.Is(err, session.ErrSessionSetConflict) || out.Next() != (session.SessionSet{}) {
		t.Fatal("self selection bypassed set version", err)
	}
}

func TestSessionSetReconstructionRejectsAmbiguousSlotsAndUnknownActive(t *testing.T) {
	f := openSetFixture(t, 2)
	set := f.twoAccounts(t)
	for _, mutate := range []func(*session.SessionSetSpec){
		func(s *session.SessionSetSpec) { s.Members[1].Slot = s.Members[0].Slot },
		func(s *session.SessionSetSpec) { s.Members[1].UserID = s.Members[0].UserID },
		func(s *session.SessionSetSpec) { s.ActiveSessionID = "other-session" },
		func(s *session.SessionSetSpec) { s.Version = 0 },
	} {
		candidate, _ := set.Bindings()
		mutate(&candidate)
		if got, err := session.NewSessionSet(candidate); !errors.Is(err, session.ErrInvalidInput) || got != (session.SessionSet{}) {
			t.Fatal("ambiguous membership entered the selection model", err)
		}
	}
}

func TestSessionSetCredentialDigestCannotBecomeOrdinarySessionOrAnotherContainer(t *testing.T) {
	custody, err := session.NewSessionSetCredential()
	if err != nil {
		t.Fatal(err)
	}
	scope := session.SessionSetScope{ContainerID: "owned-browser-set", TenantID: "tenant-a", Audience: "identity-service", Origin: testSetOrigin}
	key, err := session.NewDigestKey(8, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	digest, err := custody.Digest(key, scope)
	if err != nil || digest.KeyVersion != 8 {
		t.Fatal("original container custody has no exact durable lookup digest", err)
	}
	wire, err := custody.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := custody.Reveal(); !errors.Is(err, session.ErrTokenAlreadyRevealed) {
		t.Fatal("issuing result disclosed container credential twice", err)
	}
	parsed, err := session.ParseSessionSetCredential(wire)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := parsed.Digest(key, scope); err != nil || again != digest {
		t.Fatal("ordinary browser return lost exact credential identity", err)
	}
	ordinary, err := session.ParseToken(wire)
	if err != nil {
		t.Fatal(err)
	}
	if alternate, err := ordinary.Digest(key, string(scope.TenantID)); err != nil || alternate.Sum == digest.Sum {
		t.Fatal("container credential shared the ordinary session namespace", err)
	}
	for _, mutate := range []func(*session.SessionSetScope){
		func(s *session.SessionSetScope) { s.ContainerID = "other-browser-set" },
		func(s *session.SessionSetScope) { s.TenantID = "tenant-b" },
		func(s *session.SessionSetScope) { s.Audience = "other-service" },
		func(s *session.SessionSetScope) { s.Origin = "https://other.example" },
	} {
		changed := scope
		mutate(&changed)
		if alternate, err := parsed.Digest(key, changed); err != nil || alternate.Sum == digest.Sum {
			t.Fatal("container lookup ignored a trusted scope dimension", err)
		}
	}
}
